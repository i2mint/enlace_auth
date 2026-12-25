# enlace_auth.conditions.admin

`/_admin/api/papers`: an agreement that was signed on paper, recorded by an admin.

The file stays with the admin: the dashboard sends the hash of it, the day it was signed
and which agreement it is. The ledger keeps those, with who recorded it (as it names
everybody, never by an address) and when. Nothing here changes or removes a paper, since
a ledger is only added to.

Agreements alone, and only those that stay once accepted. What a person may take back is
theirs to give, a consent to a use of their data (`kind = "purpose"`) first of all: an
admin does not turn it on for them here.

### Functions

| [`make_papers_router`](#enlace_auth.conditions.admin.make_papers_router)(conditions, \*, ...)   | The router over the papers of a platform whose *conditions* can be read.   |
|--------------------------------------------------------------------------------------------|----------------------------------------------------------------------------|

### enlace_auth.conditions.admin.make_papers_router(conditions, `*`, user_store, admin_emails)

The router over the papers of a platform whose *conditions* can be read.

A paper is recorded while the ledger’s lock is held, which a deletion takes to
forget an account once its record is gone: either the deletion finds the paper, or
the account is not there any more. One made since with the same address is told
apart by when it was made.

* **Return type:**
  `APIRouter`
