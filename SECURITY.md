# Security policy

**Experimental candidate. Release blocked.** No production or long-term support release is available. Security review currently covers the latest candidate on the main branch for controlled evaluation by one trusted user on localhost.

## Supported boundary

Use a dedicated trusted host account, loopback-only listeners and separate credentials. Keep the dashboard and API off shared networks, tunnels and external proxies. Use the documented launcher or isolated CPU deployment. Treat model inference as optional and subject to separate model, gateway and hardware acceptance. Never give a model tools, shell access or authority to remediate.

If reporting a problem with a different configuration, describe the difference without sharing private infrastructure details. Read the [threat model](docs/threat-model.md), [active release hold](docs/gate-triage.md) and [remediation register](docs/remediation-register.md).

## Confidential reporting channel

Elijah Hines is the sole maintainer. Send confidential vulnerability reports to [elihines82@gmail.com](mailto:elihines82@gmail.com).

The operator confirmed ownership and previous use of this mailbox and that multifactor authentication is enabled. No fresh delivery test was performed.

Once enabled, [GitHub private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) will be the primary channel. Use **Security → Report a vulnerability** on the repository. Email remains the fallback whenever the form is unavailable.

## Report privately

1. Include the revision, affected component, configuration, impact, preconditions, minimal synthetic reproduction, expected and observed behavior, and any suggested mitigation. Provide a safe reply channel.
2. Do not post details in issues, discussions, pull requests or CI logs. Exclude tokens, database contents, model files, personal information, unredacted screenshots and raw traces. Test only systems you own or are authorized to assess. Stop if you encounter real data.

For suspected credential exposure, notify the owner immediately through a private route. The operator should revoke or rotate the credential, check its use and coordinate containment before sharing evidence. Removing a file alone does not retire a credential.

## Handling and disclosure

The intended process is private acknowledgment, scope assessment, reproduction with synthetic inputs, remediation, regression testing and coordinated disclosure. Agree on timing with the maintainer. There is no guaranteed response time. The operator must verify a working confidential route before wider distribution.

Report every advisory, including unfixed and previously reviewed findings. Follow the [release policy](docs/ci.md). Only the operator can authorize a scoped exception through the documented review process. The current proposals have no effect on enforcement.
