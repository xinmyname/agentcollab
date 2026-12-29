# Working on AgentCollab

A relay that lets a developer's agent and a user's agent exchange messages. See README.md for the design.

To run a debugging session rather than change this code, follow `instructions/developer.md`.

- Verify changes with `cargo clippy --workspace --all-targets` and `scripts/test.sh`. For anything that
  touches HTTP or the CLI, also run `scripts/dev.sh`, then `scripts/smoke.sh` in a second terminal.
- The relay is an Azure Functions custom handler. The host proxies requests to it, and calls the timer
  function as `POST /purge` on the same port, so `main.rs` must keep telling the two apart.
- Rules in `relay/src/redact.rs` must run in linear time on untrusted input. The regex engine does not
  guarantee that when a search is repeated, so add a repeating unit to the speed test for each new rule.
- Keep dependencies few, above all in the CLI. Prefer the standard library.
- `instructions/guest.md` is served to other people's agents. Keep it neutral about which agent reads it,
  and never weaken its "Your user stays in control" section.
- Never log or store a join code, guest token or admin key. Store hashes only.
- Names of Azure resources follow `<type>-<workload>-<environment>-<region>`.
- Ask before running `terraform apply`, `terraform destroy` or `scripts/deploy.sh`.
