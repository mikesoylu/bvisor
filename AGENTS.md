# Working on bVisor

bVisor is written in [Blood](https://github.com/anomalyco/blood). The [Blood quickstart](https://github.com/anomalyco/blood#get-started) covers installation. The release workflow uses Blood 0.0.19 on Linux x86-64.

- `package.blood` declares the `bvisor` package. The `runb` CLI starts at `bvisor.main` in `src/main.blood`.
- Use `blood guide` for syntax and language rules, `blood guide std` for typed standard library signatures and `blood guide list` for all topics.
- Run `blood check` and `blood test` after edits. Both commands read changes from disk. Run `blood lint` before submitting.
- After editing `src/kernel.blood` or `src/application_tasks.blood`, regenerate the dispatcher map with `python3 tests/coverage_map.py --write`.
- Build with `blood build --release -o runb` and run `./runb --help`. The [verification guide](ARCHITECTURE.md#verification) covers integration tests and benchmarks.
