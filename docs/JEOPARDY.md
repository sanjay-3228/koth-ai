# Jeopardy CTF implementation phases

1. **Solo board.** Enter through the desktop launcher. Save challenge descriptions, categories, expected flag formats and manually tracked progress on the device.
2. **Team board.** Add Flask endpoints backed by SQLite for matches, membership, challenge claims and notes. Let 1–4 paired participants subscribe to match events. Import local challenges on request. Test concurrent claims and reconnects.
3. **Artifact analysis.** Introduce a local worker independent of hill task execution. Start with supplied text, encoding, metadata and file inspection. Record the artifact and location behind each finding. Support cancellation and bounded processing.
4. **AI and advanced categories.** Reuse provider adapters for optional interpretation of selected evidence. Add OCR, multimedia, offline packet inspection, public-source OSINT and static program comprehension. Track provider health, usage and evidence across multiple stages. Web and pwn support covers supplied-code comprehension. Crypto support covers concepts.
5. **Verification and release.** Distinguish candidate flags, manual progress and organizer-confirmed solves. Integrate an official scoring interface where available. Benchmark evidence quality, false candidates, latency and API use on practice artifacts before packaging.
