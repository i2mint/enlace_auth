# enlace_auth.conditions.pages

The two pages of conditions: what is asked before an app opens, and what was.

Every box starts empty, and each condition has its own. What is only offered stands
apart, and “Continue” works without it. A box carries the hashes of the words beside it,
so what is recorded is what was on the screen.

### Functions

| [`label_of`](#enlace_auth.conditions.pages.label_of)(shown, \*, lang)                     | What the box of a condition says: its own label, or the one of its kind.             |
|------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------|
| [`render_ask_page`](#enlace_auth.conditions.pages.render_ask_page)(\*, lang, ask, required, ...) | The page the gate sends to; `required` and `offered` pair what to show with "again". |
| [`render_mine_page`](#enlace_auth.conditions.pages.render_mine_page)(\*, lang, mine)              | What the signed-in account accepted, with a button to take back what can be.         |
| [`screen_texts`](#enlace_auth.conditions.pages.screen_texts)(lang, \*, action)                | The sentences around the boxes, for a page that shows them itself.                   |
| [`texts`](#enlace_auth.conditions.pages.texts)(lang)                                   | The words of these pages in a language (English when there are none).                |

### enlace_auth.conditions.pages.label_of(shown, `*`, lang)

What the box of a condition says: its own label, or the one of its kind.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.conditions.pages.render_ask_page(`*`, lang, ask, required, offered, next_url, connector=None, not_now=None, action=None)

The page the gate sends to; `required` and `offered` pair what to show with
“again”.

On the way to a connector it says so, with the name of the *connector* if it has
one, and whoever would rather not goes to *not_now*, which tells the application.
What is asked for one *action* says which.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.conditions.pages.render_mine_page(`*`, lang, mine)

What the signed-in account accepted, with a button to take back what can be.

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.conditions.pages.screen_texts(lang, `*`, action)

The sentences around the boxes, for a page that shows them itself. `once` says
for which *action* it is asked, when it is for one.

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]]

### enlace_auth.conditions.pages.texts(lang)

The words of these pages in a language (English when there are none).

* **Return type:**
  [`dict`](https://docs.python.org/3/builtins/stdtypes.html#dict)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]
