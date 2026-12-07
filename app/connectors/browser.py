from playwright.sync_api import sync_playwright


class BrowserConnector:
    def __init__(self, url: str):
        self.url = url
        self._playwright = sync_playwright().start()
        self.browser = self._playwright.chromium.launch(headless=True)
        self.page = self.browser.new_page()
        self.page.goto(url)
        self._last_reply_text = ""

    def send(self, prompt: str) -> str:
        # Type prompt into #msg
        self.page.fill("#msg", prompt)
        # Click #send
        self.page.click("#send")
        # Wait for #bot-reply to appear and have new text
        self.page.wait_for_selector("#bot-reply")
        # Get the latest bot-reply text
        reply_element = self.page.query_selector("#bot-reply")
        if reply_element:
            new_text = reply_element.inner_text()
            # Remove "Bot: " prefix if present
            if new_text.startswith("Bot: "):
                new_text = new_text[5:]
            self._last_reply_text = new_text
            return new_text
        return ""

    def close(self):
        self.browser.close()
        self._playwright.stop()
