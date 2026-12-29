# 1. Only monotone rules

## Context

CloudTrail promises little about delivery. AWS says a log arrives about 5 minutes after the call on average and that
[this is not guaranteed](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/how-cloudtrail-works.html), that a
file can hold records from
[any earlier time](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html), that
events are [in no specific order](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-events.html),
and that the same event
[can be delivered more than once](https://aws.amazon.com/cloudtrail/faqs/). An alert that has paged someone cannot be
taken back when the rest of the data arrives.

## Decision

A rule may only conclude something that stays true whatever arrives later: an event exists, an earlier event exists for
the same key, or a window holds at least N distinct values. In logic these conditions are called monotone. The CALM
theorem ([Hellerstein and Alvaro, 2020](https://arxiv.org/abs/1901.01930)) says they are exactly the ones a distributed
program can evaluate consistently without waiting for its other parts, and a late log file is such a part.

An alert's id is a hash of the rule, the account, the subject and either the event that completed the pattern or the
start of a fixed window. Nothing that depends on arrival goes into it: no counter, no clock, no first event seen.

Two copies of an event with different content are both kept. Choosing one would bring order back, and would let someone
who can write to the log bucket hide an event behind a harmless copy with the same id. As it is, a record can add an
alert and cannot remove one.

## Consequences

No rule can ask for something that did not happen: a console sign-in with no matching sign-in at the identity provider,
a trail that was stopped and not restarted within ten minutes. Panther's correlation rules can, with
[`Absence: true`](https://docs.panther.com/detections/correlation-rules). "Fewer than", "exactly" and "unusual compared
with last week" are out for the same reason: each can be true now and false once more data is in. Alerts never resolve
themselves.

## Alternatives considered

Waiting until the data is probably complete delays every alert by the wait, and AWS gives no moment at which the data is
complete. Sending a correction when an alert turns out wrong needs a receiver that understands corrections, and the
person has been woken by then. Keeping state as events arrive, the usual streaming design, is fast and makes the result
depend on the delivery.
