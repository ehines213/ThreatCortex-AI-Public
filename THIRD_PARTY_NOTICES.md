# Third-party notices and attribution

Copyright (c) 2026 Elijah Hines applies to original ThreatCortex AI work. The [MIT License](LICENSE) covers project-owned software and documentation. External software, source material, model weights, brands, advisory records and third-party portions of screenshots retain their own terms. The project does not claim ownership of them or imply endorsement.

This snapshot retains the Phase 12A inventory from 22 December 2026. The demonstration uses the existing Streamlit and Python dependencies. The external browser tooling used for captures is excluded. A binary distribution would need its own complete license, notice and source bundle for the exact artifacts shipped. No such distribution is authorized by this review.

## Python dependencies

The [Python inventory](docs/python-licenses.csv) covers all 90 distinct distributions in the [runtime lock](deploy/full/requirements.lock) and [CI additions](ci/tools.lock). The review matched each wheel hash and version to the locks and read installed metadata, classifiers and bundled license files. The runtime has 12 direct and 48 transitive packages. AnyIO also serves development directly. The other 30 entries include pytest, HTTPX, Bandit, detect-secrets, pip-audit and their supporting tools. The development install can resolve differently from these Linux amd64 locks.

The two file counts are filename checks inside wheels for license or copying files and notice files. A declaration cannot describe every bundled library or asset. Retain complete upstream distributions and review the actual files before redistribution.

| Components | Conditions to address when distributing copies |
| --- | --- |
| MIT, MIT-CMU, BSD, PSF and other permissive code | Retain applicable copyright, permission, conditions, disclaimers and non-endorsement clauses. Include the [Python notices](https://docs.python.org/3.12/license.html) if shipping the interpreter. |
| [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) components | Supply license text, retain attribution, mark modifications and pass through applicable NOTICE material. Respect combined expressions such as aiohttp's Apache and MIT terms. |
| [Psycopg and psycopg-binary](https://www.psycopg.org/psycopg3/docs/basic/install.html) | Both declare [LGPL-3.0-only](https://spdx.org/licenses/LGPL-3.0-only.html). Include required GPL and LGPL texts and notices, supply covered source as applicable and preserve user modification, debugging and replacement or relinking rights. Inventory bundled libpq, TLS and other native libraries separately. |
| certifi | Preserve [MPL 2.0](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) notices and make covered source, including changes to covered files, available as required. |
| Native and browser bundles | Check NumPy's OpenBLAS and GCC runtime terms and exceptions, PyArrow's native libraries, Pillow codecs, Streamlit and pydeck frontend dependencies, fonts, maps and other assets. Retain dateutil's full dual and legacy licensing text. |

The locked wheels contain named NOTICE files for **propcache, yarl, pyarrow, requests, cyclonedx-python-lib and license-expression**. Preserve their applicable text, including aio-libs, Apache Arrow, Requests, OWASP and nexB attribution. The Streamlit, packageurl-python and pip-requirements-parser wheels had no file matched by the license filename check. Obtain their exact upstream texts before bundling. Do not treat this summary as a substitute for upstream notices.

Build tooling includes [setuptools](https://github.com/pypa/setuptools/blob/v77.0.3/LICENSE) (MIT, minimum 77.0.3 for [SPDX metadata](https://packaging.python.org/en/latest/guides/writing-pyproject-toml/)). It is resolved separately from the two locks. CI references GitHub's MIT-licensed [checkout](https://github.com/actions/checkout/blob/11bd71901bbe5b1630ceea73d27597364c9af683/LICENSE) and [setup-python](https://github.com/actions/setup-python/blob/a26af69be951a213d495a4c3e4e4022e16d87065/LICENSE), plus [Trivy 0.77.0](https://github.com/aquasecurity/trivy/blob/v0.77.0/LICENSE) (Apache 2.0). Local validation used [actionlint](https://github.com/rhysd/actionlint/blob/v1.7.12/LICENSE.txt) (MIT). The repository references these tools without vendoring their binaries.

## Containers and model

The [container inventory](docs/container-licenses.csv) lists 809 distinct evidence rows from the saved full-stack inventories and identified upstream runtimes. It combines Trivy OS records for the CPU images and Docker Scout SPDX records for the optional images. The application also uses the Python runtime lock. Source and binary package names can overlap. A vertical bar separates observed labels without determining license choice. Scanner expressions require review against package copyright files. **168 rows contain NOASSERTION**. This is incomplete evidence. It includes NVIDIA components and nginx, whose upstream terms are linked below.

| Full-stack input | Distribution review |
| --- | --- |
| Python slim on Debian Trixie | Preserve interpreter terms and Debian package notices. Obtain corresponding sources for GPL components and meet LGPL requirements for covered libraries. Review all layers, including removed build tooling. |
| PostgreSQL 17 on Alpine | Carry the [PostgreSQL license](https://www.postgresql.org/about/licence/) and review extensions, [BusyBox GPLv2](https://busybox.net/license.html) and all Alpine packages, including security updates. |
| nginx stable Alpine slim | Retain [nginx BSD terms](https://nginx.org/LICENSE), module and Alpine notices and fulfill BusyBox source obligations. |
| llama.cpp on Ubuntu with NVIDIA CUDA | Preserve [llama.cpp MIT terms](https://github.com/ggml-org/llama.cpp/blob/master/LICENSE). Review [Ubuntu redistribution policy](https://ubuntu.com/legal/intellectual-property-policy), multimedia libraries, any Ubuntu Pro entitlements and the [CUDA agreement](https://docs.nvidia.com/cuda/eula/index.html) for the exact version and permitted redistributables. Verify separate library terms, including NCCL. |

For [GPL-covered binaries](https://spdx.org/licenses/GPL-2.0-only.html), plan the applicable source delivery mechanism with matching source, patches, build instructions and license texts. Confirm any written offer satisfies the specific license. Distribution of a modified image requires a separate review even when the base is public. The development Compose file uses different images, including a moving PostgreSQL tag. Inventory those separately before transferring any image. Keep wheels, APKs, Debian archives, SBOM exports and model files outside the source repository.

During the earlier development review, the local Qwen3-4B Q4_K_M GGUF matched the SHA-256 published for the [official model revision](https://huggingface.co/Qwen/Qwen3-4B-GGUF/tree/bc640142c66e1fdd12af0bd68f40445458f3869b). The publisher declares Apache 2.0. Matching bytes do not authenticate the publisher independently or establish rights to inputs or outputs. Obtain the model separately. Any future redistribution requires the applicable license, upstream attribution and notices, a record of changes and review of accompanying assets. The deployment's existing model approval and integrity checks remain required.

## Intelligence and screenshot content

- **NIST NVD.** This product uses data from the NVD API but is not endorsed or certified by the NVD. Retain this attribution and review [NVD developer guidance](https://nvd.nist.gov/developers/start-here) before distribution. The live terms page could not be reconfirmed during this review.
- **CISA.** The [KEV data repository](https://github.com/CISAgov/kev-data#licensing) identifies [CC0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) for catalog data. Credit CISA and preserve source dates. Treat [CISA Alerts](https://www.cisa.gov/cybersecurity-advisories/alerts.xml), external references and logos separately.
- **CVE and CVSS.** Credit the [CVE Program](https://www.cve.org/Legal/TermsOfUse) for identifiers and [FIRST](https://www.first.org/cvss/) for CVSS. Preserve scoring source and version. Review the applicable terms before copying record text or redistributing scores, vectors or specifications.
- **SANS Technology Institute, Internet Storm Center**, [isc.sans.edu](https://isc.sans.edu/). The [data feed guidance](https://isc.sans.edu/feeds_doc.html) requests attribution. Verify the separate RSS article rights and permitted polling cadence before wider use. Do not assume a data feed grant covers diary prose.
- **[SecurityWeek](https://www.securityweek.com/) and [KrebsOnSecurity](https://krebsonsecurity.com/).** These feeds are supported by the application. The isolated demonstration uses only original fictional stories and sources. No blanket republication permission was verified. RSS access alone does not settle reuse rights.
- **Scanner evidence.** Preserve advisory IDs and source links. Keep vendor prose, database exports, logos and unrelated third-party material out of the repository. Review terms for any expanded redistribution of scanner data.

See the [public release review](docs/public-release-readiness.md) for the screenshot decision and repository history implications.
