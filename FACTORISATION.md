# Exact grouped supports for a fixed program

This is an adaptation of the distributivity principle in
[Olteanu and Závodný, ICDT 2012](https://www.cs.ox.ac.uk/dan.olteanu/papers/oz-icdt12.pdf)
to immediate witnesses over an existing recursive closure. See also
[F-IVM](https://doi.org/10.1007/s00778-023-00817-w) on maintaining decomposed views.
No general optimality or novelty claim follows.

## Representation and proof

Let X be the set of executions, E the effective routes and V the full
vulnerability records at one completed epoch. For key k = (destination, service)
define

* Pₖ = {(x,e) ∈ X × E | x.host = e.source and (e.destination,e.service) = k}.
* Vₖ = {v ∈ V | (v.host,v.service) = k}.
* Jremote = ⨆ₖ {Remote(x,e,v) | (x,e) ∈ Pₖ, v ∈ Vₖ}.

Every permitted pair and record in a bucket satisfy the entire remote body.
Conversely each enabled instance has exactly one route and record, hence
one key and one pair. Structural equality includes source privilege and record
identity. This proves bijectivity. To answer a specific head, restrict P by
actor and V by gained privilege. The remaining five rules have direct keys
or explicit Local instances. Cycles do not change this argument since the
DD least fixed point supplies X and the observer has no feedback.

A correlated eligibility predicate such as equality of source and record
suffixes admits only the diagonal of the 3 × 3 test. The existing specialization
is only for the fixed uncorrelated body. A compiler for future rule changes
would have to reject grouping, refine the key or filter expansion.

## Maintenance and change delivery

`src/compact.rs` consumes only normalized inputs and signed E/X/O/G changes.
Remove disappearing tuples before inserting new ones. Probe opposite indexes
as each X, E or local record changes. Each disappearing pair is observed at
the first deletion and each new pair at the last insertion. The two phases
exclude transient old/new cross terms. The same procedure covers Local.
Store P by actor and V by privilege, nested under host then service. Keep
groups with one empty side for future matches. Prune completely empty keys.

Write A⁺, A⁻ and A⁰ for new-only, old-only and common elements of A. Within
each touched group the exact remote change rectangles are

```text
added   = (P⁺ × Vnew) ⊎ (P⁰ × V⁺)
removed = (P⁻ × Vold) ⊎ (P⁰ × V⁻)
```

Partition each changed product by whether its pair changed. The first
rectangle owns the corner where both changed. `FactorStore::changes` recovers
common elements by subtracting additions from current factors, and old
records by adding removals to common records. No previous full product
is retained. Other rule changes are already explicit. `remote_rows` streams
expansion. `all` materializes an ordered answer. `incoming` and `goal_slice`
avoid unrelated hosts. `membership().last_delta()` is truth-only.

## Limits and controls

Remote factor slots number Σₖ (|Pₖ|+|Vₖ|), versus Σₖ |Pₖ||Vₖ| remote
applications. These exclude input indexes, tree nodes, strings, DD traces
and the latest signed factors. P itself can be large. Sparse groups can cost
more than explicit rows. Update work includes probes and logarithmic tree
operations per changed pair, plus DD truth work, which can still form the
projected product. Delivering r identities costs at least Ω(r). The current
ordered output can cost O(r log r) plus scans of touched groups. The indexed
control retains direct unary keys and indexes of X, E, V and local records.
It joins Remote and Local during queries. It has no signed J history.
Compare current answers across all engines, and compare signed answers only
between modes that actually maintain them.
