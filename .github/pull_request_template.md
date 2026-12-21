<!--
    - Please give your PR a title in the form "area: short description". For example "parse: add OpenMetrics 1.0 parser".

    - Please sign CNCF's Developer Certificate of Origin and sign-off your commits by adding the -s / --signoff flag to `git commit`. See https://github.com/apps/dco for more information.

    - If the PR adds or changes a behaviour or fixes a bug of a public API it would need a test that fails without the change.

    - Performance improvements would need a benchmark to prove it. See AGENTS.md for the benchmark format.

    - Go is the reference. See AGENTS.md before you port Go code.
 -->

#### What this PR changes
<!-- What changes for users of the crate and why, in two or three sentences. Justify any new dependency here. -->

#### Which issue(s) does the PR fix:
<!--
Usage: `Fixes #<issue number>` closes the issue when the PR merges.
Use `Part of #<issue number>` when the PR covers only part of a tracking issue, so the issue stays open.
Write `None` if there is no issue.
-->

<details>
<summary>Intentional differences from Go</summary>

<!-- One bullet per difference, each with a permalink at the tag pinned in tests/go-harness/go.mod. Write "None" if Rust matches Go. -->

</details>

#### Commands I ran
<!-- Commands and results, including what you did not run and why. -->

#### Tests
<!-- Upstream Go tests ported or skipped. Negative controls: which test fails without the change. Write NONE if the change has no code, for example docs or CI. -->

#### Benchmarks
<!-- Raw benchstat output with links to the before and after commits. Write NONE if the change does not touch a hot path. -->

- [ ] `specs/SPEC.md` is updated, or the change does not affect it.

#### Release notes for end users (**ALL** commits must be considered).
*Reviewers should verify clarity and quality.*

<!--
Write NONE only if there is no user-facing change.

Otherwise use one of: [FEATURE] [ENHANCEMENT] [PERF] [BUGFIX] [SECURITY] [CHANGE]
Following the pattern `[TYPE] Component: description.`

Example: [FEATURE] parse: Add OpenMetrics 2.0 parser.
-->
```release-notes

```
