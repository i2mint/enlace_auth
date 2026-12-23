# About this build

This documentation was built on **2026-12-23 00:11 UTC** from commit 9bbdfb6 on branch main, for **enlace_auth 0.1.113** (from pyproject.toml).

#### WARNING
The documentation and the package may be misaligned:

- The documented version (0.1.113) is behind the latest release on PyPI (0.1.114): `pip install enlace_auth` gives newer code than these docs describe.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | 9bbdfb609a2eea829f677070dada40a3dfbb6c39 |
| Branch              | main                                     |
| Tags at this commit | none                                     |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 51204257881                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | 9bbdfb609a2eea829f677070dada40a3dfbb6c39 (in the history of the built commit) |

## Tools

|          |         |
|----------|---------|
| epythet  | 0.2.26  |
| Sphinx   | 9.1.1   |
| docutils | 0.22.4  |
| Python   | 3.12.16 |

## Configuration as resolved

|               |                                         |
|---------------|-----------------------------------------|
| theme         | auto (Sphinx theme pydata_sphinx_theme) |
| accent        | #0e599d                                 |
| api_generator | autosummary                             |
| ignore        | tests/, scrap/, examples/               |
| agent_outputs | true                                    |
| aggregates    | md                                      |
| ai_artifacts  | true                                    |

## Package on PyPI

Latest release: 0.1.114, newer than the documented version (0.1.113).

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout 9bbdfb609a2eea829f677070dada40a3dfbb6c39
pip install "epythet==0.2.26"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).
