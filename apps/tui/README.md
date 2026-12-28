# Terminal setup clients

Planned: a linear, transcript-friendly interface and a full-screen client.
Use the shared [session and conformance contract](../../spec/plan/delivery.md).
Keep terminal detection, resizing, focus and restoration here. No prompts
on machine channels, no silent consent on EOF, no escape sequences in line
mode, no separate lifecycle logic. The selection probe is not a TUI.
