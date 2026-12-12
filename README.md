# nile-builder

Build steps only. **The Nile Player source code is private and is not in this repository.**
These workflows fetch it with a private token at build time, build it, and publish the result to
the official download page: https://ahmed-awad.pages.dev/nileplayer/

Nile Player © Ahmed Awad. All rights reserved. No license is granted to copy, modify or redistribute.
Only the repository owner can run these workflows.

## PlanMark
`planmark-release.yml` builds and signs PlanMark from its private source (saudconsulta-prog/planmark) and publishes it to
https://ahmed-awad.pages.dev/planmark/. It checks every 15 minutes whether `release.json` there asks for a newer version.
Extra secret: `PLANMARK_SIGNING_KEY` (the PlanMark cloud signing key). `BUILD_TOKEN` must also reach the planmark repo (read/write).
