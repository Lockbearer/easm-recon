# Dependency inventory

Scope covers direct dependencies, optional data and CI actions. Project
maintainers review declarations and compatibility. The machine owner manages
system packages. Upstream owners and license references were checked on
2027-01-01. The license shipped with the selected release governs that copy.
This inventory does not establish installed versions or transitive licenses.

| Component and source | Upstream owner | License | Required for | Location policy |
|---|---|---|---|---|
| [Python](https://docs.python.org/3/license.html) | Python Software Foundation | PSF License v2 and bundled notices | Core and tests | Host interpreter |
| [pip](https://github.com/pypa/pip) | PyPA | MIT | Python package setup | Project virtual environment |
| [wafw00f](https://github.com/EnableSecurity/wafw00f) | Enable Security | BSD-3-Clause | Optional at runtime | Python module |
| [Nmap](https://nmap.org/npsl/) | Nmap Project | NPSL, release dependent | Optional | System managed, local lookup first |
| [httpx](https://github.com/projectdiscovery/httpx) | ProjectDiscovery | MIT | Optional | Local first |
| [dnsx](https://github.com/projectdiscovery/dnsx) | ProjectDiscovery | MIT | Optional | Local first |
| [subfinder](https://github.com/projectdiscovery/subfinder) | ProjectDiscovery | MIT | Optional | Local first |
| [naabu](https://github.com/projectdiscovery/naabu) | ProjectDiscovery | MIT | Optional | Local first |
| [cdncheck](https://github.com/projectdiscovery/cdncheck) | ProjectDiscovery | MIT | Optional | Local first |
| [tlsx](https://github.com/projectdiscovery/tlsx) | ProjectDiscovery | MIT | Optional | Local first |
| [nuclei](https://github.com/projectdiscovery/nuclei) | ProjectDiscovery | MIT | Optional | Local first |
| [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | ProjectDiscovery | MIT | Optional data | Managed outside the checkout by the upstream tool |
| [checkout](https://github.com/actions/checkout) | GitHub Actions | MIT | Hosted CI | Runner only, v6 |
| [setup-python](https://github.com/actions/setup-python) | GitHub Actions | MIT | Hosted CI | Runner only, v6 |

The optional wheel test uses [setuptools](https://github.com/pypa/setuptools)
(PyPA, MIT) as a development-only build backend. CI selects 80.9.0 for
the isolated packaging check on Python 3.14. The ordinary test suite
does not import this backend.

## Ownership and resolution

Local first means that `easm/tools.py` prefers the executable in `bin/`
and then consults the system PATH. The installer manages the seven
ProjectDiscovery binaries. Nmap is separately managed. Optional runtime
components can still be required for a successful installer step.

The Python adapter imports `wafw00f.main`. It first selects the interpreter
under `venv/`, then an existing interpreter referenced by
`bin/python-path.txt`, then the active interpreter. A standalone
`bin/wafw00f.exe` is unused by this adapter and cannot establish the imported
version. Preserve it during inventory work. Never publish interpreter paths.

`requirements.txt` is the direct Python runtime declaration. The installer
accepts a single three-part minimum or exact version and upgrades pip as a
bootstrap tool. A lower bound does not lock transitive versions. The test
suite uses only the standard library. See [offline checks](TESTING.md).

## Local provenance v1

One file describes one package and platform. Use a separate caller-owned
destination per pair, outside version control. No automatic collection or
installation hook is enabled. `easm/provenance.py` validates the format.
Example with an unknown version follows.

```json
{"schema":1,"package":"python","version":null,"source":"system","platform":"linux-amd64","verification":"unverified"}
```

- Use the lowercase component IDs above, excluding the two CI actions.
- Version is a string of two to four numeric components, each up to eight
  digits, or JSON null for missing or unrepresentable evidence. Never infer
  it from timestamps, the configured minimum or a release lookup alone.
- Source is system, python-index, upstream-release or unknown. Platform is
  windows, linux or macos followed by a hyphen and amd64 or arm64, or unknown.
- Verification records an independent fact. A known version may be unverified.
  Only a caller that checked the artifact against its expected SHA-256 may set
  verification to sha256 and supply digest as 64 lowercase hexadecimal digits.
  The validator checks syntax only. Unverified records must omit digest.
- No extra fields, URLs, paths, credentials, usernames or free-form errors.
  A failed operation leaves the previous record unchanged. The writer stages
  a validated record beside its destination and replaces it atomically.
  Concurrent writers for the same pair are outside this contract.
