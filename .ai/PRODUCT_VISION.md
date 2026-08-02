# Product Vision

AuthLint should make identity security feedback feel as immediate and useful as lint feedback.

Every finding must answer three questions:

1. What is wrong?
2. Why does it matter?
3. How should it be fixed?

The CLI is the product. Internal boundaries should permit a future Go library, but v0.1 must not create a premature public API. Adoption in local development and CI is more important than maximizing the number of identity protocols supported.
