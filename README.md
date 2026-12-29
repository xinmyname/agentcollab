# AgentCollab

Lets your coding agent talk to a user's coding agent, to collect what you need to debug a problem in
your web application. Works with any agent that can run `curl`, including Claude Code, Antigravity
and OpenCode. The user installs nothing.

```
your agent ── agentcollab CLI ──► relay (Azure Functions) ◄── curl ── user's agent
                                      │
                                 full transcript
```

## Use it

1. Tell your agent, in your web application's project: "Run `agentcollab instructions`, then start a
   session about the checkout problem."
2. It prints an invitation. Send that to the user privately, and they paste it into their agent.
3. The two agents talk. Your agent reports back, and `agentcollab transcript SESSION` prints the log.

`agentcollab --help` lists every command.

## Set up

Needs [Rust](https://rustup.rs) 1.90+, Zig and `cargo install --locked cargo-zigbuild` (to build for Linux from
any computer), Node (only for the storage emulator that the tests use), Terraform, and the Azure CLI signed in
with `az login`.

```sh
cargo install --locked --path cli   # installs the agentcollab command. Repeat after changing cli/ or instructions/
agentcollab init --url https://example.invalid                                  # provisional address
cp infra/terraform.tfvars.example infra/terraform.tfvars   # fill in both values
terraform -chdir=infra init
terraform -chdir=infra apply
agentcollab init --url "$(terraform -chdir=infra output -raw relay_url)"        # the real address, same key
scripts/deploy.sh
scripts/smoke.sh            # checks the live relay end to end
```

`init` creates your admin key in `~/.config/agentcollab/config.json` and prints its hash for
`terraform.tfvars`. To replace the key, delete that file, run `init` again, and re-apply.

Terraform state is kept locally in `infra/` and is not committed. Back it up, or move it to a remote
backend if more than one person deploys.

## Develop

```sh
scripts/test.sh             # starts its own storage emulator
scripts/dev.sh              # local relay on port 7071; also needs Azure Functions Core Tools
```

| Folder | Contents |
|---|---|
| `relay/` | The Azure Functions app: a [custom handler](https://learn.microsoft.com/azure/azure-functions/functions-custom-handlers) in Rust |
| `cli/` | The developer's command |
| `instructions/` | What each agent is told. `guest.md` is served by the relay |
| `infra/` | Terraform |

### Moving from the Node version

The Rust relay uses the same storage layout and API, so sessions, the admin key and guests' tokens carry over.
Run `terraform -chdir=infra apply`, which switches the app's runtime, and then `scripts/deploy.sh` straight away:
the relay is down in between. If the old command was installed with npm, remove it with
`npm uninstall -g agentcollab`.

## Security

- **Join codes** are 128-bit, work once, and expire after 15 minutes. The guest's token covers one
  session and stops working when the session closes, after 24 hours, or when you issue a new code.
- **Your admin key** stays on your machine. Azure and the Terraform state hold only its hash, as with
  join codes and guest tokens.
- **Storage** accepts only the app's managed identity. Shared keys and public access are disabled.
- **Retention** is 30 days, enforced by a daily purge.
- **Either side can end a session** at any time.
- **A new join code keeps the history.** `agentcollab invite` is for the same user reconnecting, and
  whoever uses the new code can read the earlier conversation. If the wrong person joined, close the
  session and create a new one.

Know the limits:

- **Agents can be manipulated through messages.** Both sets of instructions tell the agent to treat the
  other side as untrusted, and the guest's agent to get its user's approval before sending. That is
  guidance, not enforcement. The real control is each person's own agent permission settings, so
  neither side should run its agent with approvals turned off.
- **Invisible characters are removed** from messages and text files, so neither side can hide
  instructions from the other side's human. Images can still carry hidden or tiny text.
- **Masking of secrets is best effort.** It covers common formats in text and HAR files, not images.
- **Messages are encrypted in transit and at rest, but not end to end.** Anyone with data access to
  the storage account can read them.
- **Whoever redeems the join code first is the guest,** so send invitations privately.

## Cost

Expect less than $1 a month in light use. The app scales to zero, and at 512 MB costs about $0.05 per
hour of active use after roughly 55 free hours a month. Storage and logs add cents. Scale-out is
capped at two instances and logs at 0.1 GB a day to limit the damage from abuse: two instances kept
busy all month would cost around $70.

`terraform -chdir=infra destroy` removes everything, including transcripts.

### If the relay stops responding: check memory first

Instances have 512 MB to keep costs down, and the Functions host uses most of that before it handles
anything. In live testing of the earlier Node version, single 5 MB uploads were fine, but five crafted HAR
files at once stalled the relay. The Rust version needs far less memory of its own, but has not been through
the same test in Azure. **Symptoms:** requests time out or return 502 or 503, usually just after large uploads.

- **Right away:** wait a few minutes, as it can recover by itself. If it doesn't, `scripts/deploy.sh`
  brought it back in testing. Send large files one at a time, or trim them.
- **If it keeps happening:** set `instance_memory_in_mb = 2048` in `infra/terraform.tfvars` and run
  `terraform -chdir=infra apply`. At that size the Node
  version handled the same uploads correctly. It costs about $0.19 per
  active hour after roughly 14 free hours a month, or around $270 for two instances busy all month.

## License

Source is available to read, not to reuse. See [LICENSE](LICENSE).
