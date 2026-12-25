# Lens: every unit, one by one

Another reader looks at the same code as a whole and follows the flows that matter.
That finds serious flaws and passes over plain ones. This pass goes the other way:
read every line of the files you were given, and at each function, handler and
setting ask the questions below. Do not stop at the first flaw in a unit, and do
not skip a unit because a neighbour looked the same.

Report what the code does wrong, even when something in front of it limits the
damage today: that is what `protected_by` is for. Whether it is worth fixing is
decided later, by someone who can see all of it.

**What comes in.** Which values can a caller choose: body, query, path, headers,
cookies, file names, uploaded content, messages, rows another user wrote?
- Do they reach a query, command, template, path, URL, redirect target, header,
  regular expression, parser, deserialiser, reflection or evaluated code?
- Are type, length, range and allowed values checked on the server? Can a caller
  set a field, price, state or owner that only the system should set?
- Uploads: are type and extension limited, and where is the file served from?

**Who may do it.** Is there a check, on this method too, and does it ask about
this record and not only about being signed in? Does it trust something the caller
writes, such as a role in a cookie or an address in a header? Does it still hold
for a disabled user, an expired token or an old session?

**What goes out.**
- Do errors, status codes, timing or messages tell a caller something they should
  not learn: internals, stack traces, whether an account exists?
- Do responses, logs, exports, emails and caches carry secrets, tokens, personal
  data or more fields than needed? Is output encoded for where it ends up,
  including spreadsheets?
- Response headers and cookies set or cleared here: cross-origin access, framing,
  content type, content policy, Secure, HttpOnly, SameSite, caching.

**What it relies on.**
- Randomness, hashing, encryption, signatures, comparison of secrets: right
  algorithm and mode, fresh values, verified before use?
- Outgoing connections: certificate checks on, destination fixed or limited,
  time-out set?
- Parsers and libraries: is an unsafe option switched on, or a safe one off?
- Secrets, passwords and keys in code, defaults or fallbacks. Kept in plain text?

**How much.** What bounds the size, number, depth and time of the work one caller
can cause: rows read into memory, unpaged lists, nested input, slow patterns,
unlimited attempts at login, codes, sign-up, reset or anything that sends a
message or costs money?

**In what order.** Can two requests at once both pass the same check? Can a step
be skipped, repeated or undone? If it fails halfway, what stays open?

A unit that only passes values along is fine: say `ok` and go on.
