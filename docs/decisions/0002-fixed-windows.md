# 2. Fixed, overlapping windows

## Context

"Ten different secrets read in ten minutes" needs a window, and the window has to give the alert an id that survives
late data.

A window that opens at the first matching event is precise, but the first event is whichever has arrived so far. When an
earlier one turns up, the window moves, the id changes and the same burst pages twice. Windows at fixed clock times do
not move, but a burst across a boundary is split in two halves that may both stay below the threshold. The Sigma
specification
[warns about this](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md#compatibility)
as a source of false negatives.

## Decision

Windows of length W start at every multiple of W/2 since the epoch, so each event belongs to two. For a threshold of N
distinct values:

- N values within W/2 always fire, because that span fits inside one window wherever it falls;
- 2N-1 values within W always fire, because one half of the span holds at least N of them;
- nothing fires unless some span of length W holds N values.

Each of the three is a Hypothesis test in `tests/test_engine.py`.

The count is of distinct values, not of events. AWS says that duplicates have the same event id
["in most cases"](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html), so
there are some that do not, and a client that retries one call a hundred times is not reading a hundred secrets.

## Consequences

A burst usually raises two alerts, one for each window it falls in. They share a `dedup_key`, which a pager uses to fold
them into one incident.

Exactly N values spread over more than W/2 are caught only if they fall well: the chance drops in a straight line from
certain at W/2 to none at W. Someone who knows the threshold can stay under it by going slowly, as with any
threshold.

## Alternatives considered

Windows every W/4 would make the first guarantee hold for three quarters of a window and raise up to four alerts for
each burst. Doubling W covers a whole one with two alerts, at the price of adding up values that are further apart; that
is a choice to make for each rule, not in the engine.
