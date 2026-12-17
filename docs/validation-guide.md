# Validation Guide

## Automated regression

```powershell
python -m unittest discover -s tests -v
```

Expected baseline: 110 passing tests.

## Secure execution

```powershell
python -m src.secure_platform
```

The secure executor generates an independent
run directory under reports/secure-runs.

## Browser acceptance checklist

- [ ] Dashboard opens locally.
- [ ] Four synthetic scenarios are displayed.
- [ ] Eight findings are displayed.
- [ ] Average risk equals 45.
- [ ] Risk distribution is displayed.
- [ ] Risk filter updates visible scenarios.
- [ ] English language selection works.
- [ ] Portuguese language selection works.
- [ ] CSV export works.
- [ ] JSON export works.
- [ ] Full report opens correctly.

## Evidence policy

Do not mark manual browser tests as passed
until the corresponding interaction has
been performed and verified.

Do not mark the practical laboratory as
completed without practical evidence.
