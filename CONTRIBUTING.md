# Contributing

## Bug reports and suggestions

Bug reports and suggestions are welcome in the issues. A report is most useful when it includes:

- the macOS version;
- the list mode;
- the program of the secure connection;
- what the filter's log shows at the moment of the problem.

The filter writes its log under the same subsystem and category in LegalWall Lite and in the
extended version:

```bash
log show --last 1h --info --predicate 'subsystem == "tech.uvarov.legalwall" AND category == "filter"'
```

Set `--last` so that it covers the time of the problem.

## Code changes

The core is also used in apps that are not open source. A code change can be taken only with its
author's agreement that it may be used there as well. Before writing a change, open an issue: it is
easier to agree first on what to change.

Before a pull request:

- `swift test --parallel` passes;
- the build has no warnings.
