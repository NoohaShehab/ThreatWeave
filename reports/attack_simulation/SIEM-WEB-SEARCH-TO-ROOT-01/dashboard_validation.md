# Dashboard Validation Report — `SIEM-WEB-SEARCH-TO-ROOT-01`

**Frontend Host:** `http://100.123.184.55:5173` (TCP `:5173` verified open)  
**Source Inspected:** `frontend/src/pages/DashboardPage.tsx`, `IncidentDetailsPage.tsx`, `stores/alerts.ts`, `types/api.ts`

---

## Validation Checklist

| Check | Implementation / API Evidence | Status |
|---|---|---|
| **Alert & Unique Alert Count** | `GET /api/v1/alerts` returns `totals.alerts: 13` (unique logical alerts) | **Pass** |
| **Duplicate Collapse Visibility** | `DashboardPage.tsx` & `stores/alerts.ts` render `duplicate_count` & `totals.duplicates_collapsed` (`52`) without inflating alert counts | **Pass** |
| **Severity & Status Badges** | `SeverityBadge.tsx` & `StatusBadge.tsx` consume `severity` and `status` (`queued`, `running`, `partial`, `completed`, `failed`) | **Pass** |
| **Correlated Incidents & Timeline** | `GET /api/v1/incidents` exposes `INC-0002` with `timeline`, `attack_chain`, `confirmed_facts`, `missing_information` | **Pass** |
| **Host & IP Attribution** | `source_ip`, `target_ip`, `target_asset` populated on all 13 alerts | **Pass** |
| **Response Recommendations & Approval UI** | `IncidentDetailsPage.tsx` renders `PENDING_APPROVAL` and approval/rejection controls | **Pass** |
| **Simulation Labels (`labels.simulation`)** | `frontend/src/` has **no** simulation badge on Alerts/Incidents pages (only in landing `PlatformPreviewShowcase.tsx`) | **Gap** |
