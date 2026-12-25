# Agent prompts

`lib/plan-agents.py` writes one prompt per agent to
`.claude-audit/current/prompts/<agent id>.md` and the shared brief to
`.claude-audit/current/brief.md`. The orchestrator passes the prompt file's path
and does not need to read either file.

## How to start an agent

Claude Code, Agent tool. `model` and `effort` come from `agent-plan.json`; this
skill asks for them explicitly.

```
subagent_type: "general-purpose"
description:   "<agent id>"
model:         "<model>"
effort:        "<effort>"      # leave out when the plan says null
prompt:        "Read <root>/.claude-audit/current/prompts/<agent id>.md and follow it exactly."
```

GitHub Copilot CLI, task tool. Copilot has its own model names, so leave
`model` and `effort` out and use a high-capability general-purpose model:

```
agent_type: "general-purpose"
name:       "<agent id>"
prompt:     "Read <root>/.claude-audit/current/prompts/<agent id>.md and follow it exactly."
```

## Shape of a prompt

```
Read {{root}}/.claude-audit/current/brief.md and follow it exactly.
Agent id: {{agent_id}}
Areas: {{areas}}
Categories: {{categories}} ONLY
Output suffix: {{suffix}}
Where to look:
- {{project-specific points}}
```

The "where to look" points matter. They come from `focus` on each partition and
name real files and flows, such as "the CSV export builds its query in
lib/report/query.ts". General advice belongs in the brief.
