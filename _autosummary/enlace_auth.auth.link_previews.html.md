# enlace_auth.auth.link_previews

Link previews of gated pages: what the sign-in page says about the page asked for.

A chat app that is sent a link fetches it with no session, so for a gated app it is
redirected to the sign-in page and shows “Sign in”. An app may list, by name, the pages
whose title, one line and picture anyone may see; the sign-in page then carries those as
Open Graph tags when that page is the one it will return to. The page itself stays
behind the gate: nothing here reads it, and nothing here decides who may open it.

What an app writes at the top of its `app.toml`, a file of its frontend folder:

```default
link_previews = "link-previews.json"
```

and in that file (`path` is relative to the app, `image` to the file):

```default
{"site_name": "Demo",
 "pages": [{"path": "play/one.html", "title": "One", "description": "A game.",
            "image": "previews/one.png"}]}
```

Rules that keep it from opening anything else:

- Everything is read once, at startup, into memory. A request is only ever looked up:
  the path in `next` in a dict, the picture’s name (a digest of its bytes) in another.
  No request becomes a file path.
- A path not listed gets the sign-in page it always got, so the answer does not say
  whether such a page exists. The query and the fragment are not looked at and never
  shown.
- For a listed page only, the gate also sends a signed-out request that names no type
  (`Accept: */*`, as many crawlers do) to the sign-in page, where it would answer 401.
- An app speaks only for pages the gate itself takes to be that app’s (`owns`): what
  it is called says nothing, since another app’s route can start with the same words.
- Files are taken only from the app’s own frontend folder (links resolved), and a
  picture only when its first bytes say PNG, JPEG or WebP.
- A bad entry is logged and left out; it never stops the platform or takes the others
  along. So whatever goes wrong while reading is caught: a list is no reason not to
  start.

### Module Attributes

| [`IMAGE_ROUTE`](#enlace_auth.auth.link_previews.IMAGE_ROUTE)      | Where the pictures are served (under `/auth/`, which the gate leaves open).           |
|-------------------------------------------------------------------|---------------------------------------------------------------------------------------|
| [`MAX_IMAGE_BYTES`](#enlace_auth.auth.link_previews.MAX_IMAGE_BYTES)  | Chat apps skip larger pictures, and every one is held in memory.                      |
| [`MAX_IMAGES_BYTES`](#enlace_auth.auth.link_previews.MAX_IMAGES_BYTES) | All pictures of the platform together, in each worker; past it a card has no picture. |

### Functions

| [`head_tags`](#enlace_auth.auth.link_previews.head_tags)(preview, \*, base_url)   | The `<head>` markup of *preview*, every value escaped; `""` for none.          |
|-------------------------------------------------------------------------------------|--------------------------------------------------------------------------------|
| [`load_link_previews`](#enlace_auth.auth.link_previews.load_link_previews)(apps, \*, owns) | Read the lists of every app in *apps* that sets `link_previews`.               |
| [`page_owner_check`](#enlace_auth.auth.link_previews.page_owner_check)(access_rules)     | `(app_name, path) -> bool`: does the gate send *path* to sign in for that app? |

### Classes

| [`LinkPreview`](#enlace_auth.auth.link_previews.LinkPreview)(title[, description, site_name, ...])   | What anyone may know about one gated page.                                |
|------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------|
| [`LinkPreviews`](#enlace_auth.auth.link_previews.LinkPreviews)([pages, images])                       | Every listed page of the platform, by its path, and the pictures by name. |
| [`PreviewImage`](#enlace_auth.auth.link_previews.PreviewImage)(name, media_type, body)                | A listed picture: its bytes as read at startup, and what they are.        |

### enlace_auth.auth.link_previews.IMAGE_ROUTE *= '/auth/link-previews'*

Where the pictures are served (under `/auth/`, which the gate leaves open).

### *class* enlace_auth.auth.link_previews.LinkPreview(title, description='', site_name='', image=None)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

What anyone may know about one gated page.

### *class* enlace_auth.auth.link_previews.LinkPreviews(pages=dict(), images=dict())

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

Every listed page of the platform, by its path, and the pictures by name.

#### for_next(next_url)

The preview of the page a sign-in returns to, if an app listed it.

```pycon
>>> previews = LinkPreviews(pages={"/demo/one.html": LinkPreview("One")})
>>> previews.for_next("/demo/one.html?set=a#b").title
'One'
>>> previews.for_next("/demo/two.html") is None
True
```

An address on another host is another page, whatever its path:

```pycon
>>> previews.for_next("https://x.example.com/demo/one.html") is None
True
```

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`LinkPreview`](#enlace_auth.auth.link_previews.LinkPreview)]

### enlace_auth.auth.link_previews.MAX_IMAGES_BYTES *= 40000000*

All pictures of the platform together, in each worker; past it a card has no picture.

### enlace_auth.auth.link_previews.MAX_IMAGE_BYTES *= 600000*

Chat apps skip larger pictures, and every one is held in memory.

### *class* enlace_auth.auth.link_previews.PreviewImage(name, media_type, body)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

A listed picture: its bytes as read at startup, and what they are.

### enlace_auth.auth.link_previews.head_tags(preview, `*`, base_url)

The `<head>` markup of *preview*, every value escaped; `""` for none.

The picture needs an absolute address, so it is left out when the platform’s public
address is not known. It is never taken from the request, whose `Host` anyone can
write. There is no `og:url`: it would name a page that redirects back here.

```pycon
>>> print(head_tags(LinkPreview('A "B" <c>'), base_url=None))
<meta property="og:type" content="website">
<meta property="og:title" content="A &quot;B&quot; &lt;c&gt;">
<meta name="twitter:card" content="summary">
```

* **Return type:**
  [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)

### enlace_auth.auth.link_previews.load_link_previews(apps, `*`, owns)

Read the lists of every app in *apps* that sets `link_previews`.

`owns(app_name, path)` says whether the gate holds *path* to be a page of that app
that a sign-in opens; a page it is not true of is left out.

* **Return type:**
  [`LinkPreviews`](#enlace_auth.auth.link_previews.LinkPreviews)

### enlace_auth.auth.link_previews.page_owner_check(access_rules)

`(app_name, path) -> bool`: does the gate send *path* to sign in for that app?

The gate’s own answer, not one made from the app’s name, so an app cannot list a
page of another one, nor one of the platform’s own, whatever it is called.

* **Return type:**
  [`Callable`](https://docs.python.org/3/library/collections.abc.html#collections.abc.Callable)[[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str), [`str`](https://docs.python.org/3/builtins/stdtypes.html#str)], [`bool`](https://docs.python.org/3/builtins/functions.html#bool)]
