# Working on AgentCollab

A relay that lets a developer's agent and a user's agent exchange messages. See README.md for the design.

To run a debugging session rather than change this code, follow `instructions/developer.md`.

- Verify changes with `npm --prefix relay run typecheck` and `npm --prefix relay test`. For anything that
  touches HTTP or the CLI, also run `scripts/dev.sh`, then `scripts/smoke.sh` in a second terminal.
- Node runs the TypeScript directly, so use only erasable syntax and `.ts` import extensions.
- The CLI has no dependencies. Keep it that way.
- `instructions/guest.md` is served to other people's agents. Keep it neutral about which agent reads it,
  and never weaken its "Your user stays in control" section.
- Never log or store a join code, guest token or admin key. Store hashes only.
- Names of Azure resources follow `<type>-<workload>-<environment>-<region>`.
- Ask before running `terraform apply`, `terraform destroy` or `scripts/deploy.sh`.
