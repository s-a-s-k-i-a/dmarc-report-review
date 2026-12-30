# DMARC Report Review

Review local DMARC aggregate reports offline. See how many observations passed through aligned SPF or DKIM, what receivers did with failures, and which reports were duplicates.

The parser reads XML, GZIP and ZIP files with Python 3.9+ and the standard library. It makes no network requests and needs no mailbox connection. You can use it with an agent or run it directly.

## Install the skill

Copy [the entire skill folder](skills/dmarc-report-review) into your agent’s skills directory. For Codex, run these commands from the repository root in a POSIX shell. They preserve any existing installation.

```sh
mkdir -p "$HOME/.agents/skills"
target="$HOME/.agents/skills/dmarc-report-review"
if [ -e "$target" ] || [ -L "$target" ]; then
  echo "An installation already exists. Review it before updating."
else
  cp -R skills/dmarc-report-review "$target"
fi
```

Select local files you are authorized to review and try this prompt.

> Use $dmarc-report-review to summarize these local DMARC reports. Explain how the pass count reconciles with SPF and DKIM. Flag duplicate reports and show what happened to the failures.

## Run locally

From the repository root, replace the sample filenames with your own files.

```sh
python3 -B skills/dmarc-report-review/scripts/parser.py -- "first.xml.gz" "second.zip"
```

The parser returns JSON. It keeps no history by default. For cross-run deduplication, supply a dedicated private directory outside the repository with `--state-dir` before `--`. Totals then include previous reports in that directory. Use a separate directory for each authorization scope. Add `--domain example.test` before `--` to require a specific policy domain.

If any file fails or a report ID conflicts, the parser exits with status 1 and commits no new reports. Input numbers start at 1. Separate any TLS-RPT JSON or forensic mail before retrying.

## Reading the numbers

In a synthetic example, two distinct reports and one duplicate produced 40 observations. Aligned SPF passed for 27, aligned DKIM for 29, and both for 21. That leaves **35 DMARC passes (87.5%)**. Of the five failures, receivers reported two rejections and three with no action.

These figures describe what receivers reported. Coverage may overlap or have gaps. Failure alone does not establish abuse or a delivery outcome.

## Privacy and scope

The local script returns policy domains, reporting intervals and counts. Using an agent can share these results with its model. Run the script directly if results must stay on the device. Keep reports, output and optional state private. Use synthetic data for issues.

The parser checks fields needed for counting. It does not authenticate reports or validate the entire XML schema. See [SKILL.md](skills/dmarc-report-review/SKILL.md) for input limits and state details.

## Tests

Run the synthetic tests from the repository root.

```sh
python3 -B -m unittest discover -s skills/dmarc-report-review/scripts -v
```

## License

[MIT](LICENSE)
