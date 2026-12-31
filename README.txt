CERBERUS — SIH26189 v4

FILES
- Cerberus.html — single-file frontend prototype.
- server.py — Python backend (no external pip installs required; uses Python stdlib + Pillow + local Tesseract + OpenAI/Groq/Hugging Face APIs).
- server.mjs — Node.js backend alternative with matching routes.

DEMO STARTUP (Linux / macOS — Python backend, recommended)
1. Open a terminal in this folder.
2. Set your API keys outside the source file (FREE keys first, no card needed):
   export GEMINI_API_KEY='your-free-gemini-key'    # Free Vision (aistudio.google.com/apikey -> gemini-2.5-flash)
   export OPENROUTER_API_KEY='your-free-or-key'    # Free Vision (openrouter.ai/keys -> openrouter/free)
   export GROQ_API_KEY='your-free-groq-key'        # Free Community Voice (console.groq.com/keys -> openai/gpt-oss-120b)
   # Optional paid / card-verified providers:
   # export OPENAI_API_KEY='sk-...'
   # export HF_TOKEN='hf_...'
3. Run: python3 server.py
4. Open: http://127.0.0.1:4183/

Optional Python ALPR/OCR upgrades (if you want dedicated deep-learning plate models beyond built-in Tesseract + Pillow):
   pip install fast-alpr easyocr

DEMO STARTUP (Node.js alternative)
1. export GROQ_API_KEY='...' OPENAI_API_KEY='...' HF_TOKEN='...'
2. Run: node server.mjs
3. Open: http://127.0.0.1:4183/

Run through server.mjs for Community Voice AI drafting. Direct file mode is retained only as a limited local demo fallback and cannot call the same-origin API.

FEATURES
- Civilian access opens directly with no civilian login and no citizen ID. The three role cards remain visible for the Cerberus “3” visual design; clicking Civilian enters the anonymous portal immediately. Each report receives a generated anonymous mixed-case session number containing letters, digits and safe special characters; save it to check the public status list. Staff demo credentials remain fixed for convenience: Investigator ID `investigator` / password `1234`; Police ID `police` / password `1234`.
- Civilian Helplines & Support directory with 24 searchable India/Maharashtra/Pune emergency, women/children, cyber/legal, health, disaster, transport and public-service entries, official-source links, and device call actions.
- Civilian anonymous report flow with optional local FIR draft and secure server-side Groq FIR generation.
- Civilian anonymous report flow with a public grievance-status list. The public view shows only the generated session number, category, area and workflow status; it does not show citizen IDs, full grievance text, or original evidence.
- Community Voice also creates an anonymous session number when a reviewed complaint is sent to the police queue.
- AI-assisted incident grouping is included as a presentation WIP: matching incident type, place/landmark, timing and complaint wording are clustered into one shared incident card and one shared session number. The grouped card keeps each individual AI complaint available for review; the Investigator, Police, public grievance list, AI analysis and case file views use the same group. A synthetic four-report 5th & Maple drive-by-shooting sample is added automatically when no Community Voice records exist, so the grouping feature is visible in a fresh demo.
- Community Voice sends one request to the server-side Groq proxy; the API generates English, Hindi/Devanagari, and Marathi/Devanagari drafts together. All three are kept in browser storage, and the UI shows only the currently selected language without regenerating.
- Case Board case inspectors show the original citizen grievance separately from the selected-language AI-generated FIR/complaint, with the generated language when available.
- server.mjs provides the same-origin `/api/generate-complaint` Groq proxy and local `/api/sanitize-document` endpoint; the browser never receives `GROQ_API_KEY`. PDF and DOCX evidence is sanitized locally before storage, with generic filenames and metadata fields removed. Legacy `.doc` files are rejected because they require a separate binary document converter.
- Investigator and Police roles in the prototype UI; server.mjs serves the same-origin app and complaint proxy.
- Police/Admin Command Center with a live browser-local activity overview and Detailed Logs explorer for report intake, staff access, case updates, AI drafts, registry views, Case Board movement, notes and explainable links.
- Synthetic investigator database, aliases, offenses, CDR inspector, Cytoscape network analysis, and kingpin candidate demo.
- Pune Leaflet SIM tracking, synthetic GeoJSON trajectories, rendezvous/termination timeline, and shifting faction turf polygons.
- Investigator/Police-only Faction Territory Simulator with a fictionalized Pune block map, synthetic news signals, explainable territory shifts, timeline scrubbing, playback, and human-review caveats.
- Investigator/Police-only Synthetic Entity Registry for the three retained cases, including fictional people, aliases, vehicles, plate-like tokens, OCR confidence, and explicit no-owner-lookup boundaries.
- Case Board with selected-case filtering, draggable cards, zoom/pan, explainable links, notes, and synthetic entities.
- NCRB Crime Statistics 2023 reference layer with official source links and aggregate-data caveats.
- News & Case Research scans a curated local demo index; it does not crawl all live news or private records.

SECURITY BOUNDARY
The backend provides request-size limits, path-safe static serving, security headers and a server-side Groq proxy. Civilian access does not require an account or citizen identifier.
Image evidence is decoded and re-encoded to a generic JPEG preview in the browser, which strips image EXIF metadata. PDF and DOCX evidence is sent only to the local server sanitizer, which removes standard document metadata fields before returning sanitized bytes; original filenames are never retained. Legacy `.doc` files are rejected rather than stored unsanitized.

This is a synthetic hackathon prototype. It does not identify real people, establish guilt, or connect Mahatma Gandhi with Pierre Basson.
