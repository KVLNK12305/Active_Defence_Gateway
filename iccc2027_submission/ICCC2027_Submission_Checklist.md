# ICCC 2027 Submission Checklist

**Target Venue:** 7th International Conference on Control, Communication and Computing (ICCC 2027)  
**Host / Venue:** College of Engineering Trivandrum (CET), Kerala, India  
**Conference Dates:** May 21–23, 2027  
**Authoritative Guidelines Checked:** Official ICCC 2027 portal (`https://iccc2027.cet.ac.in`, bundle `index-C4jNmL_V.js`)

---

## 1. Key Deadlines & Portal Workflow

| Milestone | Official Date / Rule | Current Status |
|---|---|---|
| Submission Window (Microsoft CMT) | Oct 15 – Dec 15, 2026 | Manuscript & PDF ready; **not submitted** |
| Acceptance Notification | Feb 15, 2027 | Pending submission & peer review |
| Camera-Ready Submission | Mar 1, 2027 | Pending acceptance |
| Conference Dates | May 21–23, 2027 | Planned (CET Trivandrum) |
| Review Model | Single-blind (`>= 2` reviewers) | Author names included intentionally |

---

## 2. Pre-Submission Technical & Formatting Checks (`ADG_ICCC2027_Manuscript`)

| Requirement | Official Rule | Verified State (`ADG_ICCC2027_Manuscript`) |
|---|---|---|
| Document Class | Official IEEE two-column conference template | `\documentclass[conference]{IEEEtran}` verified against `conference-latex-template.zip` |
| Font / Margin Integrity | No shrinking of template fonts, margins, spacing, or legibility | **Compliant:** zero geometry/font/linespread/negative-spacing hacks |
| Page Limit (including Refs) | **Max 6 pages** without extra-page charge (up to 2 extra pages @ ₹1,000 / \$25 + GST) | **6 pages** (`Pages: 6`, balanced columns via standard `\IEEEtriggeratref{7}`) |
| PDF File Size | Maximum **10 MB** | **~0.83 MiB (`868,601` bytes)** — well under 10 MB |
| Security / Encryption | Unencrypted, no password protection | **Verified (`Encrypted: no`)** |
| Author Formatting | Do not prefix names with `1st`, `2nd`, `3rd`, etc. | **Verified:** clean names, affiliations, emails, `*Corresponding author` |
| Abstract & Keywords | Concise abstract + IEEE Index Terms | **Verified:** self-contained abstract + 7 Index Terms |
| Section Hierarchy | Logical IEEE conference structure | Sections I–VI + AI Disclosure & Artifact Availability + References |
| Captions, Equations & Tables | Numbered equations, clear figure/table captions, all referenced in prose | **Verified:** Eqs. (1)–(10), Figs. 1–4, Tables I–III all referenced in text |
| Bibliography Consistency | Every cited key defined; every `\bibitem` cited; no fabricated DOIs/URLs/dates | **Verified:** 23/23 citations matched (0 uncited, 0 missing; ONF TS-007/TS-023/TS-025 dates checked) |
| Plagiarism / Similarity | Strictly `< 30%` similarity before CMT submission | **Action for Author:** Run institutional Turnitin / iThenticate check prior to CMT upload |
| AI-Use Disclosure | Mandatory statement if AI tools assisted in manuscript preparation | **Included** truthfully on Page 6 describing structural editing, conciseness, cross-checking, and edge-case discovery |
| Artifact Availability | Must reflect actual public repo state (`https://github.com/KVLNK12305/Active_Defence_Gateway`) | **Verified HTTP 200 public:** compact summaries committed; raw logs/pcaps `.gitignore`d |

---

## 3. Master vs. Conference Manuscript Comparison

| Deliverable | Target | Verified State | What Differs |
|---|---|---|---|
| [ADG_Master_Manuscript.pdf](file:///home/kushal/Projects/Active_Defence_Gateway/iccc2027_submission/ADG_Master_Manuscript/ADG_Master_Manuscript.pdf) | ~8 pages journal foundation | **8 pages** (`1,100,446` bytes, unencrypted) | Includes full Literature Table (`Table I`), `Algorithm 1` float, Parameter Table (`Table III`), `Table V` Deception table, `Fig. 4` Phase 3 plots, `Fig. 5` XDP/OVS plots, and 27 references |
| [ADG_ICCC2027_Manuscript.pdf](file:///home/kushal/Projects/Active_Defence_Gateway/iccc2027_submission/ADG_ICCC2027_Manuscript/ADG_ICCC2027_Manuscript.pdf) | `<= 6` pages ICCC 2027 submission | **6 pages** (`868,601` bytes, unencrypted) | Preserves 100% of mathematical equations (1)–(10), methodology, security fixes, offline/live numbers, all 6 limitations, AI disclosure, and repo link; folds literature grid, `Algorithm 1`, parameter table, and `Fig. 4–5` visuals cleanly into prose + `Table III` |

Because all core methodology, math, empirical metrics, and limitations fit cleanly within 6 pages without compression hacks, an optional 7–8-page conference version is **not required**.

---

## 4. Post-Acceptance Camera-Ready Checklist (Do Only After Acceptance Notice)

1. Address all reviewer feedback and prepare `ReviewResponse_<PID>.pdf` (required alongside final files).
2. Add the official IEEE copyright clearance footer to bottom-left of Page 1 (standard papers: `979-8-3315-1949-0/27/$31.00 ©2027 IEEE`).
3. Validate the camera-ready PDF through **IEEE PDF eXpress** (using the conference ID provided upon acceptance) before upload.
4. Execute the **IEEE Electronic Copyright Form (eCF)** transfer.
5. Name final submission files per convention: `PID_<id>` and `ReviewResponse_<id>`.
6. Complete **Indian Student Author** registration and fee payment (note: accepted and presented papers are *submitted for possible inclusion into IEEE Xplore* subject to IEEE quality and scope checks; do not assume automatic indexing before IEEE processing).
