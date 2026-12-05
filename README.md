# Khatri Family – Shawn Elizey guest rooms (Netlify)

Guests open the site and see the saved list. Admin logs in (default admin / admin123, change it right away)
to add, edit and remove guests and contacts. Data is stored in Netlify Blobs by the function in netlify/functions/api.mjs.

Deploy (functions need their npm package installed, so use one of these, not a plain folder drag-and-drop):
1. GitHub: push this folder to a repo, then Netlify > Add new site > Import from Git. No build command needed.
2. CLI: npm i -g netlify-cli && npm install && netlify deploy --prod

Folder layout: index.html, netlify.toml, package.json and the netlify/ folder must all sit at the top level of the repo.

Local test: npm install && netlify dev
