# 3. Stateless Lambda function

## Context

The Lambda handler runs once an hour. A rule like "trail stopped within an hour of a sign-in without MFA" needs two
events. If they are half an hour apart, every second pair is delivered in two different hours, and a handler that read
only the last hour of files would miss it. Files also arrive late.

## Decision

A run for hour H reads the files delivered in H and in the three hours before it, evaluates them from scratch and
publishes the alerts that rest on at least one event from a file of H. Nothing is stored between runs.

This works because an alert's id depends only on its events (decision 1). An alert is published in the hour that
completes it, and again under the same id if a later hour brings more evidence. Running an hour twice publishes the same
ids twice, so a failed run can be repeated without asking what it had already sent.

## Consequences

Every file is read four times. Events whose files were delivered more than three hours apart may never be seen together;
`LOOKBACK_HOURS` moves that limit, and the cost with it. With a schedule at ten minutes past the hour, an alert comes up
to 70 minutes after its last event was delivered.

A subscriber that does not compare ids, such as an email address, sees a repeated run as repeated messages. For the same
reason the function should have its asynchronous retries set to 0: a run that fails because one file is unreadable has
published everything else by then, and trying again only repeats it.

## Alternatives considered

Keeping the facts in DynamoDB would cut the delay to minutes and read each file once. It adds a table to operate, and
stored facts to migrate whenever a rule changes; today a changed rule applies to the last four hours by itself.

One invocation for each file, triggered by S3, is the usual way to be fast. It sees one file at a time, so it needs the
same table.
