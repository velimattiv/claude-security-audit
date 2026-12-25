# Lens: what is reachable that should not be

An extra pass for areas that serve web traffic or hold deployment files. File
each finding under the category in brackets, and only if that category is yours.

The question is always the same: what can a stranger with a script find or do
here that nobody meant to offer? Attackers now try every known path, every old
endpoint and every leaked key at almost no cost, so "nobody knows this address"
protects nothing.

1. **Forgotten doors** [auth, deployment]. Admin pages, dashboards, debug and
   health endpoints, API explorers, GraphQL introspection, metrics, queue and
   database consoles, preview deployments, old API versions still mounted. Check
   what is mounted in production, not what the menu shows. Compare the old
   version of an endpoint with the new one: is the newer check missing there?
2. **Defaults** [auth, secret_sprawl]. A fallback in code for a missing secret,
   seeded accounts, sample passwords, a setup page that still answers after
   setup, an auth bypass for development that depends on one environment
   variable. What happens in production when that variable is unset?
3. **What the browser receives** [secret_sprawl]. Source maps in the production
   build, secrets behind public variable prefixes (`NEXT_PUBLIC_`, `VITE_`,
   `REACT_APP_`), internal hostnames, whole server objects serialised into a
   page when it needs three fields.
4. **Storage and links** [auth, idor]. Public buckets, signed URLs that never
   expire or allow more than reading, share links with guessable ids, uploads
   served from the app's own origin.
5. **Machine credentials** [token_scope, deployment]. Workload identities, CI
   tokens and cloud roles that can do more than their job. Which one job, if
   taken over, gives away everything? Can a pull request from outside reach it?
6. **Volume** [auth, idor, injection]. For actions that cost money, send
   messages, guess a secret or read records one by one: what stops ten thousand
   calls an hour from one account, or from a hundred? Rank by damage. A missing
   limit on a harmless endpoint is not a finding.
7. **Instructions as input** [agentic, llm, supply_chain]. Files that tell AI
   agents what to do, tool descriptions, and content a model reads and then acts
   on. Who can change them, and what can the agent do without a person?

For each: name the file and line that makes it reachable. If only the live
environment can decide it, use confidence POSSIBLE and say which fact decides.
