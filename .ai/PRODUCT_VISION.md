# Product Vision

AuthLint should make identity security feedback feel as immediate and useful as lint feedback.

Every finding must answer three questions:

1. What is wrong?
2. Why does it matter?
3. How should it be fixed?

The CLI is the product. Internal boundaries should remain library-friendly, but
the project should not create a public Go API until the rule, configuration, and
compatibility contracts are proven at the v1.0 stability boundary. Adoption in
local development and CI is more important than maximizing the number of
identity protocols supported.
