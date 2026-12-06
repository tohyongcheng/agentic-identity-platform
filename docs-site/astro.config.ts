import { defineConfig } from "astro/config";
import tailwindcss from "@tailwindcss/vite";
import nimbus, {
  defineConfig as defineNimbusConfig,
} from "@cloudflare/nimbus-docs";
import { tableScroll } from "@cloudflare/nimbus-docs/markdown";

const nimbusConfig = defineNimbusConfig({
  // Docs site for the Agentic Identity Platform (v1.5.0). No public docs
  // domain exists yet — the canonical origin below is the GitHub Pages
  // address the static build deploys to; update it when the site moves.
  site: "https://tohyongcheng.github.io/agentic-identity-platform",
  title: "Agentic Identity Platform",
  description:
    "Developer docs for the Agentic Identity Platform — self-hosted, provider-agnostic agentic identity security. Tutorials, how-to guides, reference, and explanation, organised by Diátaxis.",
  locale: "en",
  github: "https://github.com/tohyongcheng/agentic-identity-platform",
  socialImageAlt: "Agentic Identity Platform documentation preview",
  // Diátaxis sidebar: Tutorials, How-to guides, Reference, Explanation.
  sidebar: {
    items: [
      "index",
      { label: "Tutorials", autogenerate: { directory: "tutorials" } },
      { label: "How-to guides", autogenerate: { directory: "how-to" } },
      { label: "Reference", autogenerate: { directory: "reference" } },
      { label: "Explanation", autogenerate: { directory: "explanation" } },
      {
        label: "GitHub",
        link: "https://github.com/tohyongcheng/agentic-identity-platform",
      },
    ],
  },
});

export default defineConfig({
  // nimbus:adapter
  output: "static",
  // Tailwind v4 via its Vite plugin (the integration Astro recommends for
  // Tailwind v4 — replaces the PostCSS plugin, which doesn't build under
  // Astro 7's Vite 8 bundler).
  vite: {
    plugins: [tailwindcss()],
  },
  // Hover-prefetch link targets so full-page navigations feel instant without
  // a client-side router.
  prefetch: {
    prefetchAll: true,
    defaultStrategy: "hover",
  },
  integrations: [
    nimbus(nimbusConfig, {
      // Authoring rules are opt-in by design — your repo, your taste. The
      // two below are the load-bearing pair: frontmatter has to validate
      // against the content schema for the page to render properly, and
      // broken internal links are 404s for your readers. Add the others
      // (heading hierarchy, code-block language, style, etc.) when you're
      // ready to enforce them — see `nimbus-docs lint --help`.
      rules: {
        "nimbus/frontmatter-shape": "error",
        "nimbus/internal-link": "error",
      },
      markdown: {
        // Wrap wide tables so they scroll instead of overflowing the page
        // (styled by `.nb-table-scroll` in src/styles/prose.css).
        hastPlugins: [tableScroll()],
        // `## Install {#install}` gives a heading a fixed id. A heading that
        // ends in other `{…}` text, such as `{account_id}` in a .md file, is
        // read as attributes too; remove this to keep it as text.
        features: { headingAttributes: true },
      },
    }),
  ],
});
