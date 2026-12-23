# enlace_auth.auth.identities

Which account an outside identity opens, whatever address it shows today.

A provider names a person by a stable subject, and shows an address that they can
change. The account a subject is linked to is written on the account itself
(`oauth_links`, see [`enlace_auth.auth.oauth`](enlace_auth.auth.oauth.html.md#module-enlace_auth.auth.oauth)); this is the way back, from the
subject to the account’s key, so that a sign-in need not read every account.

It is an index and never a proof: [`LinkedIdentities.account_of()`](#enlace_auth.auth.identities.LinkedIdentities.account_of) answers with an
account only when that account’s record, as it is now, says that it is linked to this
subject. So a reset, which unlinks, needs to do nothing here, and an entry that is
missing or stale costs no more than a look-up by address, which makes it anew.

An entry is for one provider *at one place*. A provider’s name is the operator’s word:
pointed at another server, `github` has other people under the same numbers. The other
side of that: an operator who edits the address of a provider empties its index.

### Functions

| [`is_linked`](#enlace_auth.auth.identities.is_linked)(record, provider, subject)   | Whether the account of *record* is linked to this identity.   |
|-----------------------------------------------------------------------------------------|---------------------------------------------------------------|

### Classes

| [`LinkedIdentities`](#enlace_auth.auth.identities.LinkedIdentities)(entries, accounts, \*[, ...])   | From an identity to the account it opens, over *entries*; checked against *accounts*.   |
|---------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------|

### *class* enlace_auth.auth.identities.LinkedIdentities(entries, accounts, \*, list_keys=<class 'list'>)

Bases: [`object`](https://docs.python.org/3/builtins/functions.html#object)

From an identity to the account it opens, over *entries*; checked against
*accounts*. *list_keys* lists the entries, and raises when it cannot.

```pycon
>>> accounts = {"ann@x.io": {"oauth_links": {"google": "1"}}}
>>> known = LinkedIdentities({}, accounts)
>>> google = "google", "https://accounts.google.com", "1"
>>> known.account_of(*google)
>>> known.remember(*google, account="ann@x.io")
>>> known.account_of(*google)
'ann@x.io'
>>> accounts["ann@x.io"] = {"password_hash": "reset"}
>>> known.account_of(*google)
```

#### account_of(provider, place, subject)

The key of the account linked to this identity, or None when none is known.

Raises `OSError` for an entry, or the account it names, that cannot be read
or is damaged: taken for none, the person would be given a second account.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

#### forget_account(account)

Remove the entries of *account*, and those that are damaged, which may be;
return how many were the account’s. Does all it can, then raises `OSError`
for what it could not list, read or remove: an entry holds the address.

```pycon
>>> known = LinkedIdentities({}, {"ann@x.io": {}, "bea@x.io": {}})
>>> known.remember("google", "", "1", account="ann@x.io")
>>> known.remember("google", "", "2", account="bea@x.io")
>>> known.forget_account("ann@x.io"), known.forget_account("ann@x.io")
(1, 0)
```

* **Return type:**
  [`int`](https://docs.python.org/3/builtins/functions.html#int)

#### remember(provider, place, subject, `*`, account)

Note that *account* is linked to this identity, as a sign-in has shown.
Return the other account that was noted, if it is linked to it still.

* **Return type:**
  [`Optional`](https://docs.python.org/3/library/typing.html#typing.Optional)[[`str`](https://docs.python.org/3/builtins/stdtypes.html#str)]

### enlace_auth.auth.identities.is_linked(record, provider, subject)

Whether the account of *record* is linked to this identity.

```pycon
>>> ann = {"oauth_links": {"google": "1"}}
>>> is_linked(ann, "google", "1"), is_linked(ann, "google", "2")
(True, False)
>>> is_linked(ann, "github", None), is_linked(None, "google", "1")
(False, False)
```

* **Return type:**
  [`bool`](https://docs.python.org/3/builtins/functions.html#bool)
