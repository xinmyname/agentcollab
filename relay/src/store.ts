import { odata, TableClient, type TableEntityResult } from "@azure/data-tables";
import { BlobServiceClient, type ContainerClient } from "@azure/storage-blob";
import { DefaultAzureCredential } from "@azure/identity";

export type Party = "developer" | "guest";

export interface Session {
  id: string;
  title: string;
  status: "open" | "closed";
  createdAt: string;
  expiresAt: string;
  /** Empty string when there is no outstanding join code. */
  joinHash: string;
  joinExpiresAt: string;
  /** Empty string until a guest has joined. */
  guestHash: string;
  lastSeq: number;
  attachments: number;
}

export interface Message {
  seq: number;
  at: string;
  from: Party | "system";
  kind: "text" | "attachment" | "event";
  text: string;
  attachmentId?: string;
  name?: string;
  size?: number;
}

export type Versioned = { session: Session; etag: string };

/** Another writer changed the session first. Re-read and retry. */
export class ConflictError extends Error {}

const META = "meta";
const messageKey = (seq: number) => `m${String(seq).padStart(8, "0")}`;
const statusOf = (error: unknown) => (error as { statusCode?: number }).statusCode;

/**
 * One table partition per session: a "meta" row plus one row per message. Keeping them together
 * lets a message and the session counters commit in one transaction.
 */
export class Store {
  private table: TableClient;
  private blobs: ContainerClient;
  private ready?: Promise<void>;

  constructor(table: TableClient, blobs: ContainerClient) {
    this.table = table;
    this.blobs = blobs;
  }

  static fromEnv(env: NodeJS.ProcessEnv = process.env): Store {
    const table = "relay";
    const container = "attachments";
    if (env.STORAGE_CONNECTION_STRING) {
      return new Store(
        TableClient.fromConnectionString(env.STORAGE_CONNECTION_STRING, table, { allowInsecureConnection: true }),
        BlobServiceClient.fromConnectionString(env.STORAGE_CONNECTION_STRING).getContainerClient(container),
      );
    }
    const account = env.STORAGE_ACCOUNT_NAME;
    if (!account) throw new Error("Set STORAGE_ACCOUNT_NAME or STORAGE_CONNECTION_STRING");
    const credential = new DefaultAzureCredential({ managedIdentityClientId: env.AZURE_CLIENT_ID });
    return new Store(
      new TableClient(`https://${account}.table.core.windows.net`, table, credential),
      new BlobServiceClient(`https://${account}.blob.core.windows.net`, credential).getContainerClient(container),
    );
  }

  /** Creates the table and container on first use. */
  private init(): Promise<void> {
    this.ready ??= Promise.all([this.table.createTable(), this.blobs.createIfNotExists()]).then(
      () => undefined,
      (error) => {
        this.ready = undefined;
        throw error;
      },
    );
    return this.ready;
  }

  async create(session: Session): Promise<void> {
    await this.init();
    await this.table.createEntity(toEntity(session));
  }

  async get(id: string): Promise<Versioned | undefined> {
    await this.init();
    try {
      const entity = await this.table.getEntity(id, META);
      return { session: fromEntity(entity as TableEntityResult<Record<string, unknown>>), etag: entity.etag };
    } catch (error) {
      if (statusOf(error) === 404) return undefined;
      throw error;
    }
  }

  /** Atomically writes the session and its new message, if the session is still at `etag`. */
  async commit(session: Session, etag: string, message: Message): Promise<void> {
    try {
      await this.table.submitTransaction([
        ["update", toEntity(session), "Replace", { etag }],
        ["create", { partitionKey: session.id, rowKey: messageKey(message.seq), ...message }],
      ]);
    } catch (error) {
      if ([404, 409, 412].includes(statusOf(error) ?? 0)) throw new ConflictError();
      throw error;
    }
  }

  async messages(id: string, after: number): Promise<Message[]> {
    // The upper bound stops short of the "meta" row.
    const filter = odata`PartitionKey eq ${id} and RowKey gt ${messageKey(after)} and RowKey lt 'ma'`;
    const out: Message[] = [];
    for await (const e of this.table.listEntities<Record<string, unknown>>({ queryOptions: { filter } })) {
      const { seq, at, from, kind, text, attachmentId, name, size } = e as unknown as Message;
      out.push({ seq, at, from, kind, text, ...(attachmentId ? { attachmentId, name, size } : {}) });
    }
    return out;
  }

  async list(): Promise<Session[]> {
    await this.init();
    const out: Session[] = [];
    for await (const e of this.table.listEntities<Record<string, unknown>>({ queryOptions: { filter: odata`RowKey eq ${META}` } })) {
      out.push(fromEntity(e));
    }
    return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async putFile(id: string, fileId: string, data: Uint8Array): Promise<void> {
    await this.blobs.getBlockBlobClient(`${id}/${fileId}`).uploadData(data);
  }

  async getFile(id: string, fileId: string): Promise<Buffer | undefined> {
    try {
      return await this.blobs.getBlockBlobClient(`${id}/${fileId}`).downloadToBuffer();
    } catch (error) {
      if (statusOf(error) === 404) return undefined;
      throw error;
    }
  }

  async deleteFile(id: string, fileId: string): Promise<void> {
    await this.blobs.getBlockBlobClient(`${id}/${fileId}`).deleteIfExists();
  }

  /**
   * Closes the session first, so that nothing can be added behind the delete and outlive it. The meta
   * row goes last, so an interrupted delete is still listed and can be retried. Safe to run twice at once.
   */
  async delete(id: string): Promise<void> {
    await this.seal(id);
    for await (const blob of this.blobs.listBlobsFlat({ prefix: `${id}/` })) await this.blobs.getBlobClient(blob.name).deleteIfExists();
    const keys = (await this.messages(id, 0)).map((m) => messageKey(m.seq));
    for (let i = 0; i < keys.length; i += 100) {
      const batch = keys.slice(i, i + 100);
      try {
        await this.table.submitTransaction(batch.map((rowKey) => ["delete", { partitionKey: id, rowKey }]));
      } catch (error) {
        if (statusOf(error) !== 404) throw error;
        // Another delete got to some of these first, which fails the whole batch.
        for (const rowKey of batch) await this.deleteRow(id, rowKey);
      }
    }
    await this.deleteRow(id, META);
  }

  /** Closes the session and revokes all guest access. Commits based on earlier state then conflict. */
  private async seal(id: string): Promise<void> {
    for (;;) {
      const found = await this.get(id);
      if (!found) return;
      const { session, etag } = found;
      if (session.status === "closed" && !session.guestHash && !session.joinHash) return;
      try {
        await this.table.updateEntity(toEntity({ ...session, status: "closed", guestHash: "", joinHash: "" }), "Replace", { etag });
        return;
      } catch (error) {
        // Someone else changed or removed the session: look again.
        if (![404, 412].includes(statusOf(error) ?? 0)) throw error;
      }
    }
  }

  private async deleteRow(id: string, rowKey: string): Promise<void> {
    await this.table.deleteEntity(id, rowKey).catch((error) => {
      if (statusOf(error) !== 404) throw error;
    });
  }
}

const toEntity = ({ id, ...rest }: Session) => ({ partitionKey: id, rowKey: META, ...rest });

function fromEntity(e: Record<string, unknown>): Session {
  const { partitionKey, title, status, createdAt, expiresAt, joinHash, joinExpiresAt, guestHash, lastSeq, attachments } =
    e as unknown as Session & { partitionKey: string };
  return { id: partitionKey, title, status, createdAt, expiresAt, joinHash, joinExpiresAt, guestHash, lastSeq, attachments };
}
