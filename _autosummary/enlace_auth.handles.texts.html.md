# enlace_auth.handles.texts

What the “choose your username” page says, in English and French.

Same shape as [`enlace_auth.passkeys.texts`](enlace_auth.passkeys.texts.html.md#module-enlace_auth.passkeys.texts): one dictionary per language, and
English where a text is missing. The page’s script fills in `{name}`, `{note}` and
the like. What the server refuses a name with is in [`enlace_auth.signup.texts`](enlace_auth.signup.texts.html.md#module-enlace_auth.signup.texts).

### Functions

| [`texts_for`](#enlace_auth.handles.texts.texts_for)(lang)   | Every text of the page in *lang*.   |
|--------------------------------------------------------------------|-------------------------------------|

### enlace_auth.handles.texts.texts_for(lang)

Every text of the page in *lang*.

```pycon
>>> texts_for("fr")["cancel"], texts_for("de")["cancel"]
('Annuler', 'Cancel')
```

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]
