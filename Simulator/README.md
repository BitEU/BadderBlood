# BadderBlood Continuous Activity Simulator

Generates realistic AD/network noise so Blue Team defenders have authentic telemetry to monitor, triage, and score.

Simulated business work is done **as the in-world staff whose job it is** — helpdesk technicians, sales
reps, shipping and receiving clerks, inventory control, production workers and vendor liaisons — with
their own AD accounts and passwords (`all_user_passwords.csv`), so every trace agrees: the app's record,
the IIS log and the DC's Security events name the same real person. BlackTeam accounts only read state.

---

## Quick Start

Run the orchestrator on the **DC** to deploy all phases in order:

```powershell
.\Invoke-ContinuousActivitySimulator.ps1 -LabSubnet "192.168.10.0/24"
```

Skip phases you've already deployed with `-SkipPhase1`, `-SkipPhase3`, `-SkipPhase4`, `-SkipPhase6`,
`-SkipPhase7` and `-SkipPhase8`. Phase 6 requires hMailServer to be manually installed first (see Phase 6
details below). Phases 2 and 5 were retired on 2026-12-20: the SQL-only supplier jobs and the order API
that wrote new orders into the pre-2020 archive are replaced by the Phase 7 and 8 apps.

---

## Script Reference

### Deployment Scripts — run once, on the appropriate server

| Script | Run On | Purpose |
|---|---|---|
| `Deploy-BlackTeamAccounts.ps1` | **DC** (Domain Admin) | Phase 1 — creates BlackTeam OU + 5 service accounts |
| `Deploy-HelpdeskSystem.ps1` | **IIS + SQL host** (admin) | Phase 3 — creates ITDeskDB + ASPX helpdesk endpoints |
| *(orchestrator step, no script)* | **DC** | Phase 4 — copies `all_user_passwords.csv` (written by `CreateUsers.ps1`) into `$SimulatorPath` |
| `Deploy-MailServer.ps1` | **DC / mail host** (Domain Admin) | Phase 6 — configures hMailServer, provisions mailboxes |
| `Deploy-BoxTracker.ps1` | **IIS + SQL host** (admin) | Phase 7 — BoxTracker 4, the live order system (DB, UI, API) |
| `Deploy-PurchasingPortal.ps1` | **IIS + SQL host** (admin) | Phase 8 — purchasing pages + supplier portal, vendor liaisons |

### Runtime Scripts — run continuously on the **Simulator VM**

| Script | Purpose |
|---|---|
| `Invoke-LockoutSimulator.ps1` | Phase 3 — generates account lockouts + helpdesk tickets |
| `Invoke-HelpdeskAutoResolve.ps1` | Phase 3 — a helpdesk technician on shift unlocks 80% of lockout tickets |
| `Invoke-UserSessionSimulator.ps1` | Phase 4 — simulates interactive user logons + SMB file activity |
| `Invoke-EmailSimulator.ps1` | Phase 6 — generates inter-office email traffic via SMTP |
| `Invoke-OrderSimulator.ps1` | Phase 7 — sales reps enter orders, shipping clerks pick/ship/deliver them |
| `Invoke-SupplierSimulator.ps1` | Phase 8 — production draws stock, inventory control reorders, vendor liaisons ship, receiving receives |

---

## Phase Details

### Phase 1 — BlackTeam Accounts
**Script:** `Deploy-BlackTeamAccounts.ps1` | **Runs on:** DC

Creates `OU=BlackTeam,OU=Admin` (protected from deletion) with five dedicated service accounts:

| Account | Role |
|---|---|
| `BlackTeam_Scorebot` | Reads AD/scoring state (the helpdesk team, the vendor liaisons, sales and warehouse staff) |
| `BlackTeam_SQLBot` | SQL read/write grants on ITDeskDB, NailInventoryDB, TimesheetLegacy (for scoring); runs no app |
| `BlackTeam_WebBot` | Reserved for scoring HTTP checks; runs no app (company apps use their own ApplicationPoolIdentity) |
| `BlackTeam_FileBot` | SMB file operations (Modify on C:\CorpShares\CorpData) |
| `BlackTeam_MailBot` | Reserved for Phase 6 SMTP simulation |

Outputs:
- `credentials.json` — credential store for runtime scripts (Blue Team must update within 5 min of rotation). Its `hosts` block (FQDN + IP for dc, iis, sql, smb, smtp) is how the runtime scripts find the servers from a workgroup simulator VM; `-DCHostname` / `-IisHost` / `-SmtpHost` / `-CorpShareHost` override it
- `Rules_of_Engagement.txt` — full RoE covering off-limits accounts, scoring, and flags

Default password for all accounts: `B!ackT3am_Sc0reb0t_2025#`

---

### Phase 3 — Helpdesk System + Lockout Simulation
**Deploy script:** `Deploy-HelpdeskSystem.ps1` | **Runs on:** IIS + SQL host
**Runtime scripts:** `Invoke-LockoutSimulator.ps1`, `Invoke-HelpdeskAutoResolve.ps1` | **Run on:** Simulator VM

**Database:** `ITDeskDB` with `Tickets` and `TicketHistory` tables. Tickets get auto-generated numbers (`HD-XXXXX`).
Stored procedures: `usp_SubmitTicket`, `usp_GetOpenTickets`, `usp_ResolveTicket`

**IIS endpoints** at `/apps/helpdesk/api/` (Windows Auth, no anonymous):

| Endpoint | Method | Purpose |
|---|---|---|
| `submit.aspx` | POST | Create new ticket |
| `status.aspx` | GET | Single ticket status |
| `tickets.aspx` | GET | List open tickets |
| `resolve.aspx` | POST | Update ticket status/assignee |
| `index.html` | GET | Ticket management UI (polls every 30s) |

**Lockout loop** (`Invoke-LockoutSimulator.ps1`):
- Every 5–10 min: picks 1–3 random non-privileged users
- Binds to LDAP with bad passwords `lockoutThreshold + 1–3` times → generates real **Event ID 4625** (failed logon) and **4740** (account lockout)
- Submits a helpdesk ticket for each lockout

**Auto-resolve loop** (`Invoke-HelpdeskAutoResolve.ps1`):
- The helpdesk team is found by permission: members of whatever group holds the account-unlock
  delegation (WriteProperty `lockoutTime`) on `OU=People` - BadderBlood's helpdesk group, staffed with
  the Helpdesk Analysts, Desktop Support Technicians and Service Desk leads
- Every 2–5 min one technician is on shift and works **as themselves** (password from `all_user_passwords.csv`):
  fetches open tickets, **80%** → unlocks the account over LDAP and resolves the ticket, **20%** → assigns
  it to the L1 queue (manual Blue Team triage opportunity)
- The ticket's "resolved by", the IIS log and the DC's **4767** (account unlocked) all name that technician.
  The helpdesk app records the authenticated user, never a name sent by the client
- Blue Team changes play out as in a company: a rotated technician password takes that technician off
  shift; removing the delegation stops auto-resolution (fix the Tier 1 over-delegation without breaking it)

---

### Phase 4 — User Session Simulation
**Deploy step:** handled by the orchestrator | **Runs on:** DC
**Runtime script:** `Invoke-UserSessionSimulator.ps1` | **Runs on:** Simulator VM

**Credential bootstrap:**
- `CreateUsers.ps1` (run by `Invoke-BadderBlood.ps1`) writes every normal user's password to `C:ll_user_passwords.csv`
  (columns: `SamAccountName, DisplayName, Department, Password, Domain, HomeDirectory, ShareHost`)
- Orchestrator Phase 4 copies it to `$SimulatorPathll_user_passwords.csv` (override the source with `-PasswordCsvPath`)

**Session simulator** (`Invoke-UserSessionSimulator.ps1`):
- Compiles a C# `SimLogon` class at runtime via `Add-Type` (Win32 `LogonUser` + `SafeAccessTokenHandle` from `advapi32.dll`)
- Runs 3–8 concurrent jobs per wave, staggered 0–90 s apart
- Each job:
  1. `LogonUser(LOGON32_LOGON_INTERACTIVE)` → **Event ID 4624**
  2. `WindowsIdentity.RunImpersonated` → map `\\DC\CorpData`
  3. 2–8 random file ops (Create 25% / Modify 30% / Rename 10% / Delete 10% / Copy 25%)
  4. Dwell 2–5 min
  5. Token dispose → **Event ID 4634**
- Stale users (password rotated) are skipped gracefully until `all_user_passwords.csv` reloads every 30 min
- Logs to `C:\Simulator\Logs\UserSessionSimulator_YYYYMMDD.log`

---

### Phase 7 — BoxTracker 4 (live orders)
**Deploy script:** `Deploy-BoxTracker.ps1` | **Runs on:** IIS + SQL host
**Runtime script:** `Invoke-OrderSimulator.ps1` | **Runs on:** Simulator VM

The pre-2020 system (BoxTracker 3.0) was archived into `BoxArchive2019` - read-only history behind the
LEGACY `/apps/orders` page. BoxTracker 4 is the live order system.

- **Database** `BoxTracker`: Customers (the companies named on the file shares plus the archive's long-time
  customers, each with a sales rep as account manager), Products (box types with prices), Orders,
  OrderLines, Shipments, OrderHistory; ~150 orders of seeded history
- **App** `/apps/boxtracker/` (pool `BoxTrackerAppPool`, ApplicationPoolIdentity, Windows Auth): order list
  with search and status filter, order detail, customers; API `submit`, `advance`, `orders`, `customers`,
  `products`. Who did what comes from the authenticated user
- **Order simulator**: every 2–5 min a sales rep on shift (Account Executive, Senior Account Executive,
  Business Development Representative) enters 1–3 orders, mostly for their own accounts; a shipping clerk
  on shift (Shipping Clerk, Logistics Coordinator) moves orders New → Picking → Shipped → Delivered
- **Planted weaknesses** (answer key: `BusinessApps_BoxTracker.md/.json`): SQL injection in the order
  search; detailed error pages (customErrors off) leaking stack traces and SQL text

---

### Phase 8 — Purchasing + Supplier Portal
**Deploy script:** `Deploy-PurchasingPortal.ps1` | **Runs on:** IIS + SQL host
**Runtime script:** `Invoke-SupplierSimulator.ps1` | **Runs on:** Simulator VM

- **Database** `NailInventoryDB` (BadSQL.ps1) extended: purchase orders carry the item, quantity and who
  raised / shipped / received them; `StockMovements` records every issue to production and every receipt;
  `PortalUsers` maps supplier-portal users to their supplier
- **Vendor liaisons**: one low-level plant worker per supplier (Materials Handler / Production Associate) who
  is also that vendor's contractor and manages its ordering on the vendor's behalf - the in-world reason an
  outside organisation touches the intranet. AD Description says so; group `VND-Supplier-Liaisons`
- **Apps** (own app pools, ApplicationPoolIdentity, Windows Auth): `/apps/purchasing/` (live inventory, purchase
  orders, supplier directory; API `inventory`, `pos`, `createpo`, `receive`, `issue`) and `/suppliers/` (the
  vendor side: each liaison sees and ships their own supplier's purchase orders; anyone else gets 403)
- **Supplier simulator**: each cycle a production worker draws stock, inventory control (Inventory Control
  Specialist) raises purchase orders for items below their reorder point, each liaison ships their supplier's
  pending orders, and a receiving clerk receives shipped ones into stock
- **Planted weaknesses** (answer key: `BusinessApps_Purchasing.md/.json`): every supplier's API key embedded in
  the supplier directory's page source; the supplier portal shows another supplier's orders and prices when
  given `?supplierId=` (no ownership check)

---

### Phase 6 — Email Simulation
**Pre-requisite:** Install **hMailServer** (free) manually on the DC/mail host before running Deploy-MailServer.ps1 from https://www.hmailserver.com/download_getfile?performdownload=1&downloadid=271
**Deploy script:** `Deploy-MailServer.ps1` | **Runs on:** DC / mail host (Domain Admin)
**Runtime script:** `Invoke-EmailSimulator.ps1` | **Runs on:** Simulator VM

**hMailServer setup** (`Deploy-MailServer.ps1`):
1. Verifies hMailServer COM object exists (`hMailServer.Application`) — aborts with install instructions if missing
2. Creates mail domain matching AD DNS root (e.g. `springfield.local`)
3. Provisions up to 500 hMailServer accounts for enabled AD users (constructs `firstname.lastname@domain` if EmailAddress is blank)
4. Configures SMTP relay from `127.0.0.1` and `$LabSubnet`
5. Creates `blackteam_mailbot@<domain>` relay account
6. Updates `credentials.json` smtp section with SMTP host
7. Adds DNS MX record (best-effort — requires DNS Server role on the host)

**Email simulator** (`Invoke-EmailSimulator.ps1`):
- Reads user list from `all_user_passwords.csv` (Phase 4); constructs email addresses
- **Distribution model:**
  - 75% intra-department emails
  - 25% cross-department, weighted by org hierarchy: same level 50%, ±1 level 25%, ±2 level 12.5%, ±3 level 12.5%
- **Template types:** Status Update (25%), FYI/Forward (20%), Meeting Request (15%), Question (15%), Escalation (10%), Approval Request (10%), Social/Casual (5%)
- Content: Springfield Box Factory themed (nail types, box types, customers, department jargon)
- Sends via `System.Net.Mail.SmtpClient`, authenticated as `BlackTeam_MailBot`
- Every 30–120 sec: sends 1–4 emails
- Reloads credentials every 5 min; force-reloads on 3 consecutive SMTP failures
- Logs to `C:\Simulator\Logs\EmailSimulator_YYYYMMDD.log`

---

## Execution Order

```
1.  Invoke-BadderBlood.ps1          (DC)       — base AD environment
2.  BadFS.ps1                       (DC)       — CorpData SMB share
3.  BadIIS.ps1                      (DC)       — Springfield Box Factory site
4.  BadSQL.ps1                      (DC)       — NailInventoryDB + BoxArchive2019 (must run LAST: reads BadFS's roster/reviews and BadIIS's web_config_backup.xml, and stops if they're missing)
    [Install hMailServer on DC/mail host before Phase 6]
5.  Deploy-BlackTeamAccounts.ps1    (DC)       — Phase 1
6.  Deploy-HelpdeskSystem.ps1       (IIS host) — Phase 3
7.  Copy C:\all_user_passwords.csv  (DC)       — Phase 4 (orchestrator does this)
8.  Deploy-MailServer.ps1           (DC/mail)  — Phase 6
9.  Deploy-BoxTracker.ps1           (IIS host) — Phase 7
10. Deploy-PurchasingPortal.ps1     (IIS host) — Phase 8
--- simulator VM boots ---
11. Invoke-LockoutSimulator.ps1     (sim VM)   — Phase 3 runtime (continuous)
12. Invoke-HelpdeskAutoResolve.ps1  (sim VM)   — Phase 3 runtime (continuous)
13. Invoke-UserSessionSimulator.ps1 (sim VM)   — Phase 4 runtime (continuous)
14. Invoke-EmailSimulator.ps1       (sim VM)   — Phase 6 runtime (continuous)
15. Invoke-OrderSimulator.ps1       (sim VM)   — Phase 7 runtime (continuous)
16. Invoke-SupplierSimulator.ps1    (sim VM)   — Phase 8 runtime (continuous)
```

Or use the orchestrator (`Invoke-ContinuousActivitySimulator.ps1`) on the DC to run steps 5–10 in one shot.
The VM build (`VM_setup\`) does all of this, including the simulator VM.

---

## Logs

All runtime scripts write daily rolling logs to `C:\Simulator\Logs\`:

| Log file | Source |
|---|---|
| `LockoutSimulator_YYYYMMDD.log` | `Invoke-LockoutSimulator.ps1` |
| `HelpdeskAutoResolve_YYYYMMDD.log` | `Invoke-HelpdeskAutoResolve.ps1` |
| `UserSessionSimulator_YYYYMMDD.log` | `Invoke-UserSessionSimulator.ps1` |
| `OrderSimulator_YYYYMMDD.log` | `Invoke-OrderSimulator.ps1` |
| `SupplierSimulator_YYYYMMDD.log` | `Invoke-SupplierSimulator.ps1` |
| `EmailSimulator_YYYYMMDD.log` | `Invoke-EmailSimulator.ps1` |

---

## Blue Team Notes

- **BlackTeam accounts are off-limits** — disabling/modifying them stops the simulator and voids scoring
- Credentials in `credentials.json` must be updated within **5 minutes** of any password rotation
- Lockout tickets assigned to L1 (`Invoke-HelpdeskAutoResolve`) require manual triage via the helpdesk UI
- `all_user_passwords.csv` reloads every 30 min — rotated user passwords will naturally fall out of session simulation
