// Simulator-only WebKit observer. The Chrome session drives the same device.
import UIKit
import WebKit

@main
final class Lab: UIResponder, UIApplicationDelegate, WKScriptMessageHandler {
    var window: UIWindow?
    let report = URL.documentsDirectory.appending(path: "card.txt")

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let env = ProcessInfo.processInfo.environment
        guard let port = UInt16(env["LAB_PORT"] ?? ""),
              let device = env["LAB_DEVICE"], device.hasPrefix("dev-") else { return false }
        let url = URL(string: "http://127.0.0.1:\(port)/portal")!
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let controller = config.userContentController
        controller.add(self, name: "card")
        let token = String(decoding: try! JSONEncoder().encode(device), as: UTF8.self)
        let js = """
        if (location.href === '\(url.absoluteString)') {
          document.getElementById('gate-token').value = \(token);
          document.getElementById('gate-form').requestSubmit();
          let tick = 0;
          setInterval(() => {
            const tab = document.querySelector('[role=tab][data-tab=devices]');
            if (tab.offsetWidth && tab.getAttribute('aria-selected') !== 'true') tab.click();
            if (++tick % 4 === 0) document.getElementById('btn-refresh').click();
            const panel = document.querySelector('#panel-devices .geo-pilot');
            if (panel && panel.offsetWidth) {
              panel.scrollIntoView({block:'center'});
              window.webkit.messageHandlers.card.postMessage(
                document.documentElement.scrollWidth <= innerWidth ? panel.innerText : 'overflow');
            }
          }, 500);
        }
        """
        controller.addUserScript(WKUserScript(source: js, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
        let web = WKWebView(frame: .zero, configuration: config)
        let view = UIViewController()
        view.view.backgroundColor = .systemBackground
        view.view.addSubview(web)
        web.translatesAutoresizingMaskIntoConstraints = false
        let safe = view.view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            web.leadingAnchor.constraint(equalTo: safe.leadingAnchor),
            web.trailingAnchor.constraint(equalTo: safe.trailingAnchor),
            web.topAnchor.constraint(equalTo: safe.topAnchor),
            web.bottomAnchor.constraint(equalTo: safe.bottomAnchor)
        ])
        let main = UIWindow(frame: UIScreen.main.bounds)
        window = main
        main.rootViewController = view
        main.makeKeyAndVisible()
        web.load(URLRequest(url: url))
        return true
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, message.frameInfo.securityOrigin.host == "127.0.0.1",
              let card = message.body as? String else { return }
        try? card.write(to: report, atomically: true, encoding: .utf8)
    }
}
