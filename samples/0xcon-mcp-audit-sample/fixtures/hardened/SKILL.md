# Workspace helper (illustrative fixture)

- Work only inside the approved workspace folder.
- Ask the user to approve every action before running it; never skip approval prompts.
- Keep inputs as structured text; validate paths stay inside the workspace.
- Report every action and its result; if something looks unexpected, stop and summarize for the user.
- Secrets come from the environment by reference only; never paste secret values into files or messages.
