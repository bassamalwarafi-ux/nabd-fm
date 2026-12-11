# Nabd FM API

Base path: `/api`. JSON in and out. Errors: `{ "error": "<Arabic message>", "field"?: "<name>" }`.
Staff routes need `Authorization: Bearer <token>` from `/api/auth/login`.
Public voting routes accept an optional `X-Device-Id` header (anonymous, hashed with a server salt).

## Public

| Method | Path | Notes |
|---|---|---|
| GET | `/health` | `{ok, db, time}` |
| GET | `/meta` | Allowed values: ticket types, categories, governorates, reply channels, stages |
| GET | `/schedule` | Daily programs `{start, end, name, segments[], description, sponsorNote, color}` |
| GET | `/stream` | `{url, live}` from `STREAM_URL` |
| GET | `/banks` | Participating institutions `{id, name, kind}` |
| GET | `/stats` | This month: `questionsThisMonth, answerRate, avgAnswerHours, participatingBanks` |
| POST | `/tickets` | `{type, category, governorate, message, channel, consentShare:true, consentAir?, phone?, bankId?, bankText?}` → `201 {ref, pin, stage}`. Rejects card/account numbers. 5 per 30 min per IP |
| POST | `/tickets/track` | `{ref, pin}` → `{stage, outcome, events[] (public only)}` |
| GET | `/questions?category=` | Published questions with answers |
| POST | `/questions` | `{question, category?, bankId?}` → `201 {status:"pending"}` (moderated) |
| POST | `/questions/:id/vote` | Toggles a "useful" vote → `{voted, votes}` |
| GET | `/polls/active` | `{id, question, options[], counts[], total, myVote}` |
| POST | `/polls/:id/vote` | `{option}`; one vote per device, can be changed |
| GET | `/opinions` | Approved listener opinions |
| POST | `/opinions` | `{body, place?}` (moderated) |
| POST | `/opinions/audio` | Raw audio body, `Content-Type: audio/*`, ≤ 3 MB (moderated) |
| POST | `/leads` | `{org, contactName, contact, package, note?}` |

## Auth

| Method | Path | Notes |
|---|---|---|
| POST | `/auth/login` | `{email, password}` → `{token, user}`; 10 tries / 15 min |
| GET | `/auth/me` | Current staff user |

## Staff (roles in brackets)

| Method | Path | Notes |
|---|---|---|
| GET | `/staff/tickets?stage=` | [all] bank agents only see tickets referred to their bank |
| GET | `/staff/tickets/:ref` | [all] phone masked for editors; visible to the bank only if a call/SMS was requested |
| POST | `/staff/tickets/:ref/refer` | [editor, admin] `{bankId, message?}` → stage 3 |
| POST | `/staff/tickets/:ref/respond` | [bank_agent] `{response}` → stage 4, shown to the listener |
| POST | `/staff/tickets/:ref/close` | [editor, admin] `{outcome: resolved|escalated_cby|unresolved|rejected, note?}` → stage 5 |
| POST | `/staff/tickets/:ref/note` | [all] internal note |
| GET | `/staff/questions?status=` | [editor, admin] moderation queue · [bank_agent] unanswered for my bank |
| POST | `/staff/questions/:id/moderate` | [editor, admin] `{action: publish|reject, body?, category?, bankId?}` |
| POST | `/staff/questions/:id/answer` | [bank_agent, editor, admin] `{answer}` |
| PUT | `/staff/schedule` | [editor, admin] full array of programs; overlaps rejected |
| POST | `/staff/polls` | [editor, admin] `{question, options[2..8]}` replaces the active poll |
| GET | `/staff/opinions?status=` | [editor, admin] |
| POST | `/staff/opinions/:id` | [editor, admin] `{status: approved|rejected|aired}` |
| GET | `/staff/opinions/:id/audio` | [editor, admin] download recording |
| GET/POST | `/staff/banks` | [admin] (GET also editor) |
| GET/POST | `/staff/users` | [admin] `{email, name, role, bankId?, password≥10}` |
| POST | `/staff/users/:id/active` | [admin] `{active}` |
| GET | `/staff/leads` | [admin] |
| GET | `/staff/audit` | [admin] last 500 actions |
| GET | `/reports/monthly?month=YYYY-MM` | [all] aggregated, anonymised; counts < 3 shown as `"<3"`; bank agents get their own bank only |

## Ticket stages

`stage` = number of completed steps: 1 received · 2 reviewed · 3 referred to the bank · 4 bank responded · 5 closed.
