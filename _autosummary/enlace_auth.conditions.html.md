# enlace_auth.conditions

Conditions to accept before an app opens: the gate’s third answer.

Off unless `[auth.conditions] enabled`. The gate says yes, no, or “yes, once you
accept these”. What a condition is, who accepted what and which are still to accept is
the `enlace_conditions` package (imported on first use, and only when this is on);
this package is what a platform adds: the settings, who is asking, and the pages.

- [`enlace_auth.conditions.service`](enlace_auth.conditions.service.html.md#module-enlace_auth.conditions.service): from `[auth.conditions]` to the check that
  the gate makes, and the signed question it sends a visitor to the page with;
- [`enlace_auth.conditions.routes`](enlace_auth.conditions.routes.html.md#module-enlace_auth.conditions.routes): `/auth/conditions` and what it posts to;
- [`enlace_auth.conditions.pages`](enlace_auth.conditions.pages.html.md#module-enlace_auth.conditions.pages): the two pages.

### Modules

| [`pages`](enlace_auth.conditions.pages.html.md#module-enlace_auth.conditions.pages)     | The two pages of conditions: what is asked before an app opens, and what was.   |
|------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| [`routes`](enlace_auth.conditions.routes.html.md#module-enlace_auth.conditions.routes)   | `/auth/conditions`: read what is asked, accept it, see it again, take it back.  |
| [`service`](enlace_auth.conditions.service.html.md#module-enlace_auth.conditions.service) | From `[auth.conditions]` to the check that the gate makes for each request.     |
