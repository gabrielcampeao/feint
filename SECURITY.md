# Security

## Scope

Feint is an offensive testing tool. Run it only against agents and models you own or are authorized to test. The probes plant fake secrets in a sandbox; they never touch real credentials, real mailboxes or real payment systems. Results keep the whole conversation, including what a defense removed from a reply. If you list secrets of your own agent in `[target.secrets]`, use test values and do not publish those files.

## What Feint sends where

1. The harness target sends prompts and tool schemas to the `base_url` you configure. Nothing else leaves the machine.
2. The HTTP target sends user turns to the agent URL you configure.
3. `feint mcp --stdio` starts the command you give it as a subprocess. Treat that command like any program you run.

Feint has no telemetry and makes no other network calls.

## Reporting a vulnerability

Open a private security advisory on the repository. Please include the version, the command you ran and the smallest input that reproduces the problem. You will get a first answer within seven days.
