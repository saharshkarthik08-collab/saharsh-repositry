import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import time

def security_crawler(start_url, max_pages=10, max_depth=2):
    headers = {"User-Agent": "CyberSecurityCrawler/1.2"}
    visited = set()
    to_visit = [(start_url, 0)]  # store (url, depth)
    pages_crawled = 0
    findings = []

    while to_visit and pages_crawled < max_pages:
        url, depth = to_visit.pop(0)
        if url in visited or depth > max_depth:
            continue

        print(f"\n🔍 Scanning: {url} (depth {depth})")
        try:
            response = requests.get(url, headers=headers, timeout=8)
            response.raise_for_status()
        except Exception as e:
            print(f"⚠️ Error visiting {url}: {e}")
            continue

        visited.add(url)
        pages_crawled += 1

        # Collect headers of interest
        for k, v in response.headers.items():
            if k.lower() in ["server", "x-powered-by", "set-cookie"]:
                findings.append((url, k, v))

        soup = BeautifulSoup(response.text, "html.parser")

        # Highlight sensitive-looking links
        for a in soup.find_all("a", href=True):
            link = urljoin(url, a["href"])
            if any(kw in link.lower() for kw in ["admin", "login", "config", "secure"]):
                print(f"✨ Sensitive-looking link: {link}")
                findings.append((url, "link", link))
            if link.startswith("http") and link not in visited:
                to_visit.append((link, depth + 1))

        time.sleep(1)  # polite delay

    print("\n✅ Crawl finished. Summary of findings:")
    for f in findings:
        print(f" - {f}")

if __name__ == "__main__":
    security_crawler("https://example.com", max_pages=5, max_depth=1)
