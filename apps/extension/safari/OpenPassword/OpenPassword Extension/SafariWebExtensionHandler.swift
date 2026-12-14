//
//  SafariWebExtensionHandler.swift
//  OpenPassword Extension
//
//  OpenPassword's extension doesn't use native messaging (everything runs in the web extension and talks
//  to your own server). This handler only exists because Safari requires one: it answers nothing and
//  never logs message contents.
//

import SafariServices

class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {

    func beginRequest(with context: NSExtensionContext) {
        context.completeRequest(returningItems: [], completionHandler: nil)
    }

}
