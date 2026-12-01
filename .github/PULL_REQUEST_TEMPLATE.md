## Summary

-

## Checklist

- [ ] Python 3.10+ standard library only (zero external third-party packages added)
- [ ] Strictly read-only against GCP (no autonomous IAM mutations; generated scripts default to dry-run)
- [ ] Zero real GCP project IDs, organization IDs, credentials, or local filesystem paths included
- [ ] `python3 -m unittest discover -s tests -v` passes locally
