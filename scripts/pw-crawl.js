#!/usr/bin/env node
// pw-crawl: Playwright-based JS-rendered deep crawler for SPAs
// Usage: pw-crawl <URL> [--deep]
// Returns: page title, all links, all forms, JS-rendered API calls
// --deep flag: navigate discovered routes to capture more API calls and forms

const { chromium } = require("playwright");
const url = process.argv[2];
const deepMode = process.argv.includes("--deep");

if (!url) {
  console.log("Usage: pw-crawl <URL> [--deep]");
  process.exit(1);
}

// Known SPA routes for common frameworks (Angular, React)
// These are routes pw-crawl will try to visit in deep mode
const COMMON_SPA_ROUTES = [
  "/", "/#/login", "/#/register", "/#/search", "/#/basket",
  "/#/contact", "/#/about", "/#/score-board", "/#/complain",
  "/#/chatbot", "/#/order-history", "/#/recycle", "/#/track-result",
  "/#/privacy-security/privacy-policy", "/#/privacy-security/change-password",
  "/#/administration", "/#/accounting", "/#/photo-wall", "/#/deluxe-membership",
  "/#/forgot-password", "/#/wallet", "/#/address/saved",
];

(async () => {
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: "/usr/bin/chromium",
      args: ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"]
    });

    const context = await browser.newContext();
    const page = await context.newPage();

    // Collect ALL API calls across all pages
    const allApiCalls = new Set();
    const allLinks = new Set();
    const allForms = [];
    const allButtons = new Set();
    const pagesVisited = [];

    // Intercept network requests to capture API calls
    page.on("request", req => {
      const reqUrl = req.url();
      if (reqUrl.includes("/api/") || reqUrl.includes("/rest/") || reqUrl.includes("/b2b/")) {
        allApiCalls.add(`${req.method()} ${reqUrl}`);
      }
    });

    // --- Crawl a single page and extract data ---
    async function crawlPage(pageUrl, label) {
      try {
        await page.goto(pageUrl, { waitUntil: "networkidle", timeout: 15000 });
        await page.waitForTimeout(2000); // let Angular/React render

        const data = await page.evaluate(() => {
          const links = [...new Set(
            Array.from(document.querySelectorAll("a[href], [routerlink], [ng-reflect-router-link]"))
              .map(el => el.href || el.getAttribute("routerlink") || el.getAttribute("ng-reflect-router-link"))
              .filter(Boolean)
          )];
          const forms = Array.from(document.querySelectorAll("form, [formgroup], mat-form-field")).map(f => {
            const inputs = Array.from(f.querySelectorAll("input,textarea,select,mat-select")).map(i => ({
              name: i.name || i.getAttribute("formcontrolname") || i.getAttribute("placeholder") || i.id,
              type: i.type || i.tagName.toLowerCase(),
            }));
            return {
              action: f.action || f.getAttribute("formgroup") || "(angular form)",
              method: f.method || "POST",
              inputs: inputs.filter(i => i.name),
            };
          }).filter(f => f.inputs.length > 0);
          const buttons = Array.from(document.querySelectorAll("button,[role=button],mat-icon"))
            .map(b => b.textContent.trim()).filter(t => t.length > 0 && t.length < 50);
          const apiCalls = performance.getEntriesByType("resource")
            .filter(r => r.name.includes("/api/") || r.name.includes("/rest/") || r.name.includes("/b2b/"))
            .map(r => r.name);
          return { title: document.title, links, forms, buttons, apiCalls };
        });

        pagesVisited.push(label || pageUrl);
        data.links.forEach(l => allLinks.add(l));
        data.forms.forEach(f => allForms.push({ ...f, page: label || pageUrl }));
        data.buttons.forEach(b => allButtons.add(b));
        data.apiCalls.forEach(a => allApiCalls.add("GET " + a));

        return data;
      } catch (e) {
        // Page navigation failed — not critical
        return null;
      }
    }

    // --- Phase 1: Crawl landing page ---
    console.log("=== Playwright JS-Rendered Crawler ===");
    console.log("Target: " + url);
    console.log("Mode: " + (deepMode ? "DEEP (multi-route)" : "SINGLE PAGE"));
    console.log("");

    const landingData = await crawlPage(url, "Landing Page");
    if (landingData) {
      console.log("Page Title: " + landingData.title);
    }

    // --- Phase 2: Deep mode — visit SPA routes ---
    if (deepMode) {
      console.log("\n=== Deep Crawl: Navigating SPA Routes ===");
      const baseUrl = url.replace(/\/$/, "");

      for (const route of COMMON_SPA_ROUTES) {
        if (route === "/") continue; // already visited
        const fullUrl = baseUrl + route;
        const routeLabel = route;
        const result = await crawlPage(fullUrl, routeLabel);
        if (result) {
          console.log("  Visited: " + route + " (" + result.links.length + " links)");
        }
      }

      // Also try any Angular routes discovered from the landing page
      const angularRoutes = [...allLinks].filter(l =>
        l.includes("/#/") && !COMMON_SPA_ROUTES.some(r => l.endsWith(r))
      );
      for (const route of angularRoutes.slice(0, 10)) {
        const result = await crawlPage(route, route);
        if (result) {
          console.log("  Discovered & visited: " + route);
        }
      }
    }

    // --- Output Results ---
    console.log("\n=== Pages Visited (" + pagesVisited.length + ") ===");
    pagesVisited.forEach(p => console.log("  " + p));

    console.log("\n=== All Links Found (" + allLinks.size + ") ===");
    [...allLinks].sort().slice(0, 50).forEach(l => console.log("  " + l));

    console.log("\n=== Forms Found (" + allForms.length + ") ===");
    allForms.forEach(f => {
      console.log("  [" + f.page + "] Action: " + f.action + " Method: " + f.method);
      f.inputs.forEach(i => console.log("    Input: " + i.name + " (" + i.type + ")"));
    });

    if (allButtons.size > 0) {
      console.log("\n=== Buttons (" + allButtons.size + ") ===");
      [...allButtons].slice(0, 20).forEach(b => console.log("  " + b));
    }

    const apiList = [...allApiCalls].sort();
    if (apiList.length > 0) {
      console.log("\n=== API Calls Observed (" + apiList.length + ") ===");
      apiList.slice(0, 40).forEach(a => console.log("  " + a));
    }

    // --- Summary for LLM consumption ---
    console.log("\n=== ATTACK SURFACE SUMMARY ===");
    console.log("Total unique links: " + allLinks.size);
    console.log("Total forms with inputs: " + allForms.length);
    console.log("Total API endpoints observed: " + apiList.length);
    console.log("Pages crawled: " + pagesVisited.length);

    // Extract unique API endpoints (without query params) for targeted testing
    const uniqueEndpoints = [...new Set(
      apiList.map(a => {
        try {
          const u = new URL(a.replace(/^(GET|POST|PUT|DELETE) /, ""));
          return u.pathname;
        } catch { return a; }
      })
    )].sort();

    if (uniqueEndpoints.length > 0) {
      console.log("\n=== UNIQUE API ENDPOINTS (test each with sqlmap/curl) ===");
      uniqueEndpoints.slice(0, 30).forEach(e => console.log("  " + e));
    }

  } catch (e) {
    console.error("Error:", e.message);
  } finally {
    if (browser) await browser.close();
  }
})();
