# PayLab: find it, prove it, fix it

A small card-payments API built with six realistic security flaws, then fixed one commit at a time. It is a personal lab project with fake data. It contains no employer or client code.

**[Read the assessment report](docs/ASSESSMENT.md)**

| ID | Flaw | Severity | Proof it is fixed |
|---|---|---|---|
| PL-01 | Unsigned JWTs accepted | Critical | `test_pl01_*` |
| PL-02 | Cardholder can call the admin route | High | `test_pl02_*` |
| PL-03 | Any user can read any card (BOLA) | Medium | `test_pl03_*` |
| PL-04 | Mass assignment raises spending limit | Medium | `test_pl04_*` |
| PL-05 | SQL injection in search | Medium | `test_pl05_*` |
| PL-06 | Full card number and CVV returned | Medium | `test_pl06_*` |

## What to look at

- `docs/ASSESSMENT.md`: findings with CVSS scores, reproduction steps and fixes
- `git log --oneline`: one focused commit per fix
- `tests/test_security.py`: each attack written as a regression test

## Run it

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest -q                                 # 7 pass
uvicorn app.main:app --host 127.0.0.1               # terminal 1
python exploits/run_exploits.py                     # terminal 2: all six blocked
```

## See the attacks work

```bash
git checkout vulnerable
uvicorn app.main:app --host 127.0.0.1               # terminal 1
git show main:exploits/run_exploits.py | python     # terminal 2: all six succeed
python -m pytest -q                                 # 6 fail, 1 passes
git checkout main
```

Demo logins are `alice`, `bob` and `admin`, each with the password `<name>-lab-pass`.

> The `vulnerable` tag is insecure on purpose. Run it only on your own machine and never expose it to a network.
