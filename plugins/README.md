# Client hooks and scheduled maintenance

Install augmem on PATH, run `augmem seed-rules`, then merge the selected directory's files into the project root. Include hidden files. For Windsurf merge the .codeium directory into your home directory and .windsurf into the project. Restart the client and review any trust prompts. Keep the store outside version control.

For absolute executable paths and safe merging, use `augmem init --client NAME --dry-run` and review the plan before running without the preview flag. Use `--project ID` to scope skill hints. If your client launches a separate shell, make sure it receives the same AUGMEM_STORE, AUGMEM_PROJECT and key-file configuration. Never put key material in project files.

| Client | Event configuration | Behavior |
|---|---|---|
| [Claude Code](https://code.claude.com/docs/en/hooks) | .claude/settings.json | SessionStart and UserPromptSubmit add context. PreCompact and Stop report a summary. |
| [Codex](https://developers.openai.com/codex/hooks) | .codex/hooks.json | SessionStart and UserPromptSubmit add context. PreCompact and Stop check the current store. |
| [Cursor](https://cursor.com/docs/agent/hooks) | .cursor/hooks.json | sessionStart adds context. beforeSubmitPrompt allows the prompt to proceed. preCompact and stop check the store. |
| [Gemini CLI](https://geminicli.com/docs/hooks/reference) | .gemini/settings.json | SessionStart and BeforeAgent add context. PreCompress and AfterAgent report a summary. |
| [Windsurf](https://docs.windsurf.com/windsurf/cascade/hooks) | .windsurf/hooks.json | pre_user_prompt and post_cascade_response are observational. Use MCP to retrieve context. |
| [VS Code](https://code.visualstudio.com/docs/copilot/customization/hooks) | .github/hooks/augmem.json | sessionStart adds context. userPromptSubmitted, preCompact and agentStop run checks. |

Hooks read a snapshot, never save prompt text and exit successfully with empty JSON when unavailable. The time limit is 1.5 seconds. ACL deployments should use authenticated MCP calls for retrieval. To disable, remove the augmem hook entries from the corresponding settings file.

## Schedulers

Review the executable and key paths before installation. Use a private key file readable only by the account running the job. Keep a separate backup. A restore drill deletes its scratch copy after verification.

- Linux users can install the encrypted service as ~/.config/systemd/user/augmem-maintain.service with the timer from ../templates. Enable augmem-maintain.timer in the user service manager.
- On macOS replace USER_HOME with an absolute path, place the plist in ~/Library/LaunchAgents and load it with launchctl.
- On Windows replace AUGMEM_HOME with an absolute directory containing augmem.exe, memory.store and store.key. Import the XML into Task Scheduler for the current user.
