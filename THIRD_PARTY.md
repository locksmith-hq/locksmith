# Third-party material

Locksmith is licensed under AGPL-3.0 (server components, see `LICENSE`) and Apache-2.0 (SDKs, CLI, plugins, schemas, see `LICENSE-APACHE`). This file lists data vendored into the repository. Dependencies are tracked separately by `cargo deny check licenses` and `npm`.

| Material | Location | Source | Licence |
|---|---|---|---|
| AWS service model (operation names, endpoint prefixes) | `crates/ls-proxy/src/aws/data/aws-model.json` | Derived from botocore service models shipped with aws-cli 2.15.6; regenerate with `scripts/gen-aws-model.py` | Apache-2.0, Copyright Amazon.com, Inc. or its affiliates |
| AWS Signature Version 4 test suite | `crates/ls-proxy/tests/fixtures/sigv4/` | awslabs/aws-c-auth signing test suite (header-based cases only); see the `NOTICE` file in that directory | Apache-2.0 (see `NOTICE`) |
| Key formats `smith scan` finds: the first of three catalogs | `crates/ls-hooks/src/rules.json` | Derived from `config/betterleaks.toml` of Betterleaks 2.0.3 (https://github.com/betterleaks/betterleaks); regenerate with `scripts/gen-scan-rules.py`, which says which rules are left out and why | MIT, Copyright (c) 2026 Zachary Rice (see `crates/ls-hooks/LICENSE-rules`) |
| Key formats `smith scan` finds: the second | `crates/ls-hooks/src/rules.json` | Derived from the generated rules of `kingfisher-rules` 5.0.1 (https://github.com/mongodb/kingfisher), some of which come from Veles / OSV-SCALIBR; changed by the same script | Apache-2.0, Copyright MongoDB, Inc. and Copyright 2026 Google LLC (see `crates/ls-hooks/LICENSE-rules`) |
| Key formats `smith scan` finds: the third | `crates/ls-hooks/src/rules.json` | Derived from `pkg/rule/rules` of Titus 1.3.1 (https://github.com/praetorian-inc/titus), itself derived from NoseyParker; changed by the same script | Apache-2.0, Copyright 2023-2026 Praetorian Security, Inc. (see `crates/ls-hooks/LICENSE-rules`) |
| Brand marks of the secrets-sync providers (SVG path data and official colours) | `packages/integrations/src/provider-icons.ts` | Simple Icons 16.40.0 (https://github.com/simple-icons/simple-icons, npm `simple-icons`); each entry names the brand's own source page | CC0-1.0. The marks are trademarks of their owners, shown only to name the product a sync writes to |
| Brand marks of the agent integrations (SVG) | `packages/integrations/src/icons.ts` | Lobe Icons (https://github.com/lobehub/lobe-icons) | MIT, Copyright (c) 2023 LobeHub. The marks are trademarks of their owners, shown only to name the product |
