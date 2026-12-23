# enlace_auth.conditions.connectors

What must be accepted before a connector gets a token.

`[auth.oauth_server.resource_conditions]` names conditions for a connector’s resource
URL. The authorization server ([`enlace_auth.auth.oauth_server`](enlace_auth.auth.oauth_server.html.md#module-enlace_auth.auth.oauth_server)) asks
[`ConnectorConditions`](#enlace_auth.conditions.connectors.ConnectorConditions) before it shows its consent page, and again at each token
it gives. The browser is sent to the page that asks, and back; a program is told to
authorize again, which brings its person to that page.

The gate cannot do this: a connector’s requests carry a token and no session, so nobody
is there to accept anything.

### Classes

| [`ConnectorConditions`](#enlace_auth.conditions.connectors.ConnectorConditions)(conditions, resources)   | The conditions of a platform's connectors, by resource.   |
|-----------------------------------------------------------------------------------------------|-----------------------------------------------------------|

### *class* enlace_auth.conditions.connectors.ConnectorConditions(conditions, resources)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

The conditions of a platform’s connectors, by resource.

A mistake in them (a condition that nobody declared, say) is logged at the start,
and shuts that connector and no other.

#### page(refusal, going, `*`, connector=None, not_now=None)

The address of the page that asks, and sends the person on to *going*.

It names the *connector*, and whoever would rather not is sent to *not_now*.
The page follows that address wherever it leads: give only one that is known to
be the client’s.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

#### refusal(email, resource)

`None` when *email* accepted what *resource* asks for, else why not.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`Refusal`](enlace_auth.conditions.service.html.md#enlace_auth.conditions.service.Refusal)]

#### *property* resources *: [frozenset](https://docs.python.org/3/builtins/stdtypes.html#frozenset)[[str](https://docs.python.org/3/builtins/stdtypes.html#str)]*

The connectors that ask for something. Another resource, or one of these
written otherwise, asks for nothing, so the server authorizes listed ones only.
