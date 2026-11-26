# Claude Presentation Instructions

Use the prompt below in Claude. For the most accurate deck, attach `README.md`, `REDIS_POSTGRES_ARCHITECTURE.md`, and any genuine dashboard screenshots or demo screenshots you want included. If Claude cannot access the repository, provide those files as context.

## Copy-ready prompt

```text
Create a polished, editable PowerPoint presentation about the Sentinel project using the attached README, architecture notes, screenshots, and source files as the sources of truth.

AUDIENCE AND PURPOSE
- Audience: a technical project review panel, instructor, or classmates who understand basic software concepts but may not be cybersecurity specialists.
- Purpose: explain the security problem, Sentinel's current solution, how data flows through the system, demonstrate what works today, and honestly describe its limits and next steps.
- Target: 10 slides for a 7-10 minute presentation, in English, widescreen 16:9.

ACCURACY RULES
- Treat the supplied project files as authoritative. Do not invent deployment status, test results, detection rates, users, performance numbers, incidents, certifications, or production readiness.
- Distinguish implemented features from experimental, optional, or planned features. The web app currently provides file and URL scanning, incident history, authentication endpoints, a React dashboard, and a Redis-to-Socket.IO alert bridge. The file watcher is separately launched. Process and network monitor modules are experimental and are not automatically started by the web app.
- Describe file scanning as static analysis; Sentinel does not execute uploaded files.
- Describe risk scores as heuristic signals, not definitive malware verdicts. A clean external reputation lookup does not prove a URL or file is safe. The URL ML component is optional and is not a validated production model.
- AI incident reports use a Groq API-compatible endpoint with a Llama model, not the Anthropic Claude API. Keep the product's AI reporting separate from Claude, which is only being used to create this presentation.
- PostgreSQL stores incident history. Redis supports short-lived caching and best-effort Pub/Sub; Pub/Sub does not replay missed alerts. MongoDB is included in the local Compose setup for threat-intelligence development, but do not claim it is central to the current incident flow unless source evidence confirms that.
- Authentication endpoints issue JWTs, but do not imply every API route is protected or that the system is production-secure.
- If something cannot be verified, label it as a limitation or omit it. Never turn roadmap items into completed features.

STORY AND SLIDE ORDER
1. Title: Sentinel, a prototype threat-monitoring and incident-triage platform. Use a concise subtitle, presenter name placeholder, and date placeholder.
2. The problem: suspicious files and URLs can arrive faster than manual review; frame this as context, not a quantified claim.
3. Sentinel at a glance: file and URL analysis, risk signals, incident history, and a live dashboard.
4. File-analysis workflow: file watcher or upload -> static analysis -> risk score -> incident record -> dashboard. Show the exact signals only when supported by the source (hash, entropy, signatures, strings, YARA, PE inspection, optional VirusTotal hash reputation).
5. URL-analysis workflow: URL -> reputation, typosquatting, domain-age, lexical, DNS, and optional ML signals -> heuristic risk score. Make clear that providers and optional components may be unavailable.
6. System architecture: React/Vite frontend, FastAPI backend, PostgreSQL, Redis, Socket.IO bridge, optional external reputation/AI services. Use a readable diagram based on the attached architecture document.
7. Dashboard and incident lifecycle: use supplied genuine screenshots if available. Otherwise create a clearly labeled conceptual mockup; do not present fabricated UI as a screenshot or fake alert data as a real result.
8. Technology and implementation: summarize the verified stack and the separation between watchers, analysis services, API, persistence, and presentation.
9. Current limitations and responsible use: heuristic scoring, optional integrations, experimental standalone monitors, best-effort real-time delivery, and remaining authorization/production-hardening work.
10. Roadmap and close: propose clearly labeled next steps based on existing gaps, then end with one concise takeaway and a Q&A prompt.

VISUAL DIRECTION
- Make it feel like a serious, contemporary security-operations product, not a generic AI pitch deck.
- Use a restrained near-black or charcoal foundation, readable off-white text, and controlled lime/cyan signal accents. Preserve strong contrast and generous spacing.
- Prefer meaningful architecture diagrams, workflow arrows, small evidence callouts, and authentic product imagery/screenshots over decorative stock images.
- Avoid hooded-hacker imagery, random code rain, glowing padlocks, gratuitous gradients, dense paragraphs, and tiny labels.
- Keep each slide focused on one main idea. Use short headlines, sparse copy, consistent terminology, and speaker notes for supporting explanation.

DELIVERABLE
- Create an editable .pptx with speaker notes and a source/editable file if your tools support it.
- Also provide a slide-by-slide outline with each slide's key message and any assumptions or placeholders.
- Include a references/source slide or concise source notes for project-specific claims, pointing to the supplied README, architecture document, and relevant code areas. Do not add unsupported external statistics.
- Before finishing, check that labels are readable, diagrams are accurate, slide text fits, and the deck consistently distinguishes current behavior from roadmap items.
```