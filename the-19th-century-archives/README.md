# Discord Notes

A shared notebook for Discord account IDs. Users sign in with Discord, add notes to an account ID, and all signed-in users can read the shared notes.

## Features

- Discord OAuth sign-in using the \`identify\` scope.
- Add a Discord user ID, optional username/display name, and a note.
- Shared note list visible to all signed-in users.
- Search notes by Discord ID, name, note text, or author.
- PostgreSQL storage for notes and sessions.

## Hosting

Requires Node.js 20+, Express, and PostgreSQL.

Set these environment variables in the hosting provider:

- \`NODE_ENV=production\`
- \`DATABASE_URL\` — PostgreSQL connection string
- \`PGSSLMODE=require\` when the database provider requires SSL
- \`SESSION_SECRET\` — a random secret of at least 32 characters
- \`DISCORD_CLIENT_ID\`
- \`DISCORD_CLIENT_SECRET\`
- \`DISCORD_REDIRECT_URI\` — the full callback URL, for example \`https://YOUR-SERVICE.onrender.com/auth/discord/callback\`

In the Discord Developer Portal, add the exact same callback URL under OAuth2 Redirects.

## Deployment

The hosting service root directory remains:

\`the-19th-century-archives\`

Build command: \`npm install\`

Start command: \`npm start\`

The app creates the \`discord_notes\` and session tables automatically when it starts. Existing unrelated database tables are not deleted.

## Privacy and note visibility

Only users signed in with Discord can open the site. Every signed-in user can read every note and add new notes. Notes should be factual and respectful. The site does not retrieve other users' Discord profiles from an ID; the optional username is entered by the person adding the note.
