import fs from 'fs';
const files = ['rules.js', 'pipeline.js', 'remoteConfig.js'];
for (const f of files) {
  const p = `.test-dist/${f}`;
  if (fs.existsSync(p)) {
    let c = fs.readFileSync(p, 'utf8');
    c = c.replace(/from\s*['"]\.\/firebase['"]/g, 'from "./firebase.js"');
    c = c.replace(/from\s*['"]firebase\/remote-config['"]/g, 'from "./firebase.js"');
    fs.writeFileSync(p, c);
  }
}
console.log('Test dist imports patched.');
