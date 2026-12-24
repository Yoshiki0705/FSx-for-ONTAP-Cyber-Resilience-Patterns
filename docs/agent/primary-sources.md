# AWS primary sources to read first
> Read this before stating an FSx for ONTAP spec, limit or performance figure, or before reporting a condition as unconfirmed. `AGENTS.md` remains authoritative on any disagreement.
Read the two pages below in full before you write about FSx for ONTAP specs, limits or performance, and before you report a condition as unconfirmed or not documented. Hub notes and past records do not replace them.
| Page | Why read it |
|---|---|
| [Quotas](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/limits.html) | The upper bounds on file systems, volumes, snapshots, SVMs and S3 Access Points. The limits that change only when S3 Access Points are in use sit under the "Maximum number of volumes" row of the table |
| [Performance](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/performance.html) | The network and disk baselines and bursts for each throughput capacity, and how they differ by generation and Region. Use it as the ceiling when you read a measurement |
## Steps
1. Read both pages in full. A search snippet is not a source.
2. If the `.html` body comes back nearly empty, fetch the same URL ending in `.md`. On 2026-12-25 the Performance page returned 108 bytes as `.html` and about 28 KB as `.md`.
3. Record the date you read the pages in the document you write, in its environment section or body.
4. For a condition you were asked about, check the wording of the matching row before you answer. A row can carry sub-items of the form "When using ...", so do not stop reading in the middle of a row.
5. When the pages do not state a condition, write "not stated on the page" with the date you read it.
6. Compare every spec claim and measurement result with the AWS User Guide, the API Reference, the AWS Blog and What's New, and record the read date.
## What was missed
On 2026-12-25, a report called the volume-count limit under S3 Access Points "unconfirmed" on the strength of a Hub note alone. The "Maximum number of volumes" row of the [Quotas](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/limits.html) page lists the values for that case: 491 for 1 HA pair, 975 for 2 HA pairs and 903 for 12 HA pairs. The Quotas page had not been opened.
