# ADR 0016: Website direction — Identity Evidence Desk

- Status: Accepted
- Date: 2026-12-28
- Owners: AuthLint maintainers

## Context

The first AuthLint website design was polished but relied on common developer-SaaS patterns: a dark grid background, gradient headline treatment, repeated rounded cards, and decorative numbered labels. Those choices made the site feel interchangeable and did not use AuthLint's strongest product artifacts: rules, findings, policies, exit codes, and CI evidence.

AuthLint needs a visual language that earns developer trust, explains the product quickly, supports documentation and answer-oriented content, and remains inexpensive to host and maintain.

## Decision

AuthLint's website will use the **Identity Evidence Desk** direction.

The site should feel like an open-source security instrument: part terminal, part review report, and part technical field manual. Real AuthLint artifacts define the visual system instead of decorative dashboard metaphors.

The design system uses:

- A light, pale-blue/teal page field rather than a decorative grid or black canvas.
- Deep petrol ink for terminal evidence and high-contrast calls to action.
- Cyan as the primary signal color.
- Amber and rust for severity and warning semantics.
- Hairline rules, open layouts, and restrained square or lightly rounded geometry.
- Rule IDs, commands, findings, exit codes, and policy files as first-class visual content.
- Tables, lists, report panels, and workflow bands instead of generic feature-card grids.

The homepage's primary narrative is:

```text
Token + policy -> local inspection -> CI evidence
```

The public site will not imply a hosted dashboard, fabricate adoption metrics, or use testimonials and performance claims without evidence.

## Alternatives considered

### Refined Dark CLI

Keep the existing dark aesthetic while removing gradients and generic cards. This would reduce implementation cost but retain too much of the existing visual language and would be less distinctive.

### Hosted Security Dashboard

Present AuthLint as a dashboard product. Rejected because AuthLint is currently a local/CI CLI and does not offer a hosted dashboard. The visual promise would outrun the product.

## Consequences

Positive:

- The website's visual identity comes directly from the product's real workflow.
- Concrete rule content is useful to both developers and search/answer systems.
- The design remains static, framework agnostic, and compatible with free-tier hosting.
- Future documentation, guides, and rule pages can reuse the same report and evidence primitives.

Tradeoffs:

- The site is less conventionally “SaaS polished” and more opinionated.
- More care is required when adding new sections so they remain evidence-led.
- Color semantics must remain consistent: cyan for signal, amber/rust for findings, petrol for evidence surfaces.

## Implementation boundary

The first implementation slice changes website presentation only: shared tokens, navigation, homepage composition, report artifact, workflow band, rule table, install section, and project proof. It does not change AuthLint CLI behavior, public APIs, release artifacts, deployment provider, or runtime data collection.
