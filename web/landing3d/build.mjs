// Gera assets/landing_scene.html: um arquivo só, sem CDN em tempo de execução.
import { build } from "esbuild";
import { readFileSync, writeFileSync } from "node:fs";

const out = await build({
  entryPoints: ["main.js"], bundle: true, minify: true, write: false,
  format: "iife", target: "es2020", legalComments: "none",
  loader: { ".png": "dataurl", ".webp": "dataurl", ".woff2": "dataurl" },
});
const js = out.outputFiles[0].text.replaceAll("</script", "<\\/script");
const html = readFileSync("scene.html", "utf8").replace("/*__BUNDLE__*/", () => js);
writeFileSync("../../assets/landing_scene.html", html);
console.log("assets/landing_scene.html", (html.length / 1024).toFixed(0), "KB");
