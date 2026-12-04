// Plain-English explanations for every check, shown by the popup's "Why?"
// button and in the printable report. Written for people who
// aren't technical: short, no jargon, and advice aimed at the visitor (the
// report's `fix` field already covers what the site owner should change).
// Pure module: no browser APIs.

const OWNER = "The site owner should fix this, so there's nothing you need to do.";

export const EXPLANATIONS = {
  // ---- Connection & Headers ------------------------------------------------
  headers: {
    why: "We couldn't read the site's security settings, so some protections can't be checked.",
    whatToDo: 'Reload the page and open the report again.',
  },
  https: {
    why: 'Without encryption (the padlock), anyone on the same Wi-Fi or network can read or change what you send and see.',
    whatToDo: "Don't enter passwords, card numbers or personal details on this page.",
  },
  hsts: {
    why: 'This makes your browser always use the secure version of the site, so nobody can quietly switch you to an unprotected one.',
    whatToDo: 'Use a bookmark or type the address with https:// at the start, especially on public Wi-Fi.',
  },
  csp: {
    why: 'This rule limits which code a page is allowed to run, which helps stop attackers from slipping harmful code into it.',
    whatToDo: `Be a little more careful about what you type here. ${OWNER}`,
  },
  clickjacking: {
    why: 'Without this, another site could show this page invisibly and trick you into clicking buttons you can\'t see.',
    whatToDo: 'Be wary if this page appears inside another site or asks you to click in odd places.',
  },
  nosniff: {
    why: "This stops the browser from guessing what kind of file it's opening, a trick attackers can use to run harmful files.",
    whatToDo: OWNER,
  },
  referrer: {
    why: 'This controls how much of the page address is passed on to other sites when you click a link.',
    whatToDo: 'Nothing urgent. Other sites may be able to see which page you came from.',
  },
  permissions: {
    why: 'This lets a site switch off features like your camera, microphone and location for anything it embeds.',
    whatToDo: "Only allow camera, microphone or location requests you're expecting.",
  },
  disclosure: {
    why: 'Showing exact software versions makes it easier for attackers to look up known weaknesses.',
    whatToDo: OWNER,
  },
  mixed: {
    why: 'Some parts of this secure page load without encryption, so others on the network could watch or swap them.',
    whatToDo: 'Avoid entering sensitive information on this page, especially on public Wi-Fi.',
  },

  // ---- Phishing Signals ----------------------------------------------------
  domain: {
    why: "We couldn't read this web address, so we can't check it for tricks.",
    whatToDo: 'Double-check the address bar before entering anything.',
  },
  'url-userinfo': {
    why: 'Everything before an "@" in a web address is ignored, so the real site may not be the one you think.',
    whatToDo: 'Leave this page and type the address of the site you meant to visit yourself.',
  },
  local: {
    why: 'This page is running on your own computer or home network, not the public internet.',
    whatToDo: "Nothing to do if you're testing something you built.",
  },
  'ip-host': {
    why: 'Real businesses almost always use a name, not a string of numbers. Scam pages often skip getting a name.',
    whatToDo: "Don't log in or pay here unless you know exactly why you're on this address.",
  },
  punycode: {
    why: 'This address uses special characters, which scammers use to make a fake name look exactly like a real one.',
    whatToDo: "Check the spelling carefully and don't log in unless you're sure it's the real site.",
  },
  lookalike: {
    why: 'Scam sites often use names that look almost the same as well-known brands to fool you.',
    whatToDo: "If this isn't the real site, close it and type the brand's address yourself.",
  },
  tld: {
    why: 'Web addresses ending like this are cheap and often used for scams, although plenty of honest sites use them too.',
    whatToDo: 'Take extra care before logging in or paying.',
  },
  subdomains: {
    why: 'Very long addresses can hide the real site name. For example, paypal.com.example.xyz is not PayPal.',
    whatToDo: 'Look at the end of the name, just before the first "/". That part is the real site.',
  },
  'domain-age': {
    why: 'Scam sites are usually brand new, so an address registered only recently is a warning sign.',
    whatToDo: 'Be extra careful with very new sites, especially if they ask you to log in or pay.',
  },
  'brand-impersonation': {
    why: "Phishing pages copy a famous company's name and logo, but they can't use that company's real web address.",
    whatToDo: "Don't log in here. Type the company's real address yourself or use its official app.",
  },
  formjacking: {
    why: 'Some hacked shops run hidden code that copies card numbers and passwords as you type and sends them to criminals.',
    whatToDo: "Don't enter payment or login details on this page. Pay somewhere you trust, or tell the shop.",
  },
  forms: {
    why: 'We check whether login forms send your password safely and to the right site.',
    whatToDo: 'Reload the page so its forms can be checked.',
  },
  'password-http': {
    why: 'Your password would be sent without encryption, so others on the network could read it.',
    whatToDo: "Don't type your password here. Go to the site by typing its address and check for the padlock.",
  },
  'form-http': {
    why: 'Whatever you type into this form is sent without encryption and can be read by others on the network.',
    whatToDo: "Don't send personal information through this form.",
  },
  'password-cross-site': {
    why: "Your password would be sent to a different website than the one you're on, which is a common phishing trick.",
    whatToDo: "Only log in if you trust both sites. If you're unsure, type the site's address yourself.",
  },
  'autofill-hidden': {
    why: 'This page has hidden form boxes your browser might fill in with your details without you seeing them.',
    whatToDo: "Don't use autofill here. Type only the information you actually need to give.",
  },
  'clipboard-hijack': {
    why: 'This page changed what you copied, a trick used to swap in a scammer\'s bank details, wallet address or command.',
    whatToDo: 'Check anything you paste from this site before you use it, especially payment details.',
  },
  bitb: {
    why: 'This page shows something that looks like a separate login window, but it is really just part of the page.',
    whatToDo: "Don't log in through it. A real pop-up window can be dragged outside the browser.",
  },
  tabnabbing: {
    why: 'A page can be swapped for a fake copy while its tab sits in the background, a trick to get you to log in to a scam site.',
    whatToDo: 'If a tab you return to suddenly asks you to log in, close it and open the site yourself.',
  },

  // ---- Trackers ------------------------------------------------------------
  trackers: {
    why: 'Trackers record what you do across many websites to build a profile of you for advertising.',
    whatToDo: "If this bothers you, turn on your browser's tracking protection or use a content blocker.",
  },
  'session-recording': {
    why: 'Session recording tools can replay your mouse movements, clicks and typing on this page.',
    whatToDo: "Avoid typing anything private here that you don't need to.",
  },
  'third-parties': {
    why: 'Every outside company this page contacts can learn that you visited it.',
    whatToDo: 'Nothing urgent. Fewer outside companies is better for your privacy.',
  },

  // ---- Links ---------------------------------------------------------------
  links: {
    why: 'We check the links on this page for tricks that hide where they really go.',
    whatToDo: 'Reload the page so its links can be checked.',
  },
  'links-scanned': {
    why: 'Checking every link helps catch ones that pretend to go somewhere they don\'t.',
    whatToDo: 'Hover over a link before clicking to see where it really goes.',
  },
  'link-mismatch': {
    why: 'A link that shows one web address but takes you to another is a classic phishing trick.',
    whatToDo: 'Hover over links before clicking and check the real destination.',
  },
  'link-userinfo': {
    why: 'Links with an "@" in them can make a fake site look like a real one.',
    whatToDo: "Don't click these links. Type the address of the site you want yourself.",
  },
  'link-data': {
    why: 'These links open a page hidden inside the link itself, which scammers use to get fake pages past safety filters.',
    whatToDo: "Don't click these links.",
  },
  'link-punycode': {
    why: 'These links go to addresses with special characters that can imitate well-known names.',
    whatToDo: 'Hover over them to check where they go before clicking.',
  },
  'link-ip': {
    why: 'Links to an address made only of numbers are unusual for real sites and common in scams.',
    whatToDo: 'Only click these if you know where they lead.',
  },
  'link-http': {
    why: 'These links go to pages without encryption, so what you do there can be seen by others on the network.',
    whatToDo: "Don't enter personal details on pages you reach from these links.",
  },
  'link-shortener': {
    why: "Shortened links hide where they really go until you've already clicked.",
    whatToDo: 'Hover over a shortened link and use "Reveal destination" before clicking.',
  },
  'link-javascript': {
    why: 'These links run code on the page instead of opening a new page. They are common and usually harmless.',
    whatToDo: 'Nothing to do.',
  },

  // ---- Single-link check (right-click "Check this link") ---------------------
  parse: {
    why: "This link isn't a normal web address, so we can't tell where it goes.",
    whatToDo: "Don't open it unless you know exactly what it is.",
  },
  javascript: {
    why: 'This link runs code on the page instead of opening a website, which can be used to steal what you type.',
    whatToDo: "Don't click it unless you trust this site completely.",
  },
  data: {
    why: 'This link carries a whole page inside itself with no real website behind it, a trick used for fake login pages.',
    whatToDo: "Don't click it, and never log in on a page it opens.",
  },
  mailto: {
    why: "This link opens your email app to write a message. It doesn't take you to a website.",
    whatToDo: 'Check who the email is addressed to before sending anything.',
  },
  phone: {
    why: "This link starts a phone call or text message. It doesn't take you to a website.",
    whatToDo: 'Make sure you recognise the number before calling or texting.',
  },
  scheme: {
    why: 'This is not a normal web link. It may open another app or a file on your computer.',
    whatToDo: "Only open it if you were expecting it to open an app.",
  },
  http: {
    why: 'The page this link opens is not encrypted, so others on the network could see or change it.',
    whatToDo: "Don't enter passwords or personal details on the page it opens.",
  },
  shortener: {
    why: "Shortened links hide where they really go until you've already clicked.",
    whatToDo: 'Use "Reveal destination" to see where it goes before opening it.',
  },
  port: {
    why: 'This link includes an unusual number after the site name, which most normal websites never need.',
    whatToDo: 'Be careful if you didn\'t expect this. It is common for home devices and test sites.',
  },
  'redirect-param': {
    why: 'This link may pass you on to a different site, a trick scammers use to hide behind a trusted name.',
    whatToDo: 'Check the final address in the address bar before entering anything.',
  },

  // ---- Page Code -----------------------------------------------------------
  libraries: {
    why: 'Old versions of common building blocks used by websites have known security holes that attackers can use.',
    whatToDo: `Be a little more careful on this site. ${OWNER}`,
  },
  secrets: {
    why: "Passwords or keys left in a page's code can let anyone get into the site's private systems or data.",
    whatToDo: 'Your data on this site could be at risk if it gets broken into. The site owner should remove and replace these keys.',
  },
  sri: {
    why: 'Code loaded from shared servers without a safety check could be swapped for harmful code if that server is hacked.',
    whatToDo: OWNER,
  },

  // ---- Cookies ---------------------------------------------------------------
  cookies: {
    why: 'Cookies keep you logged in, so they need protecting from being stolen.',
    whatToDo: 'Reload the page so cookies can be checked.',
  },
  'cookie-secure': {
    why: 'Cookies without this protection can be sent without encryption, letting others on the network steal your login.',
    whatToDo: 'Avoid logging in to this site on public Wi-Fi.',
  },
  'cookie-httponly': {
    why: 'If harmful code gets onto the page, it could read your login cookie and take over your account.',
    whatToDo: "Log out when you're finished, especially on shared computers.",
  },
  'cookie-samesite': {
    why: 'Cookies that are sent along when other sites contact this one can let those sites act as you here.',
    whatToDo: "Log out when you're finished with this site.",
  },
};


export const GENERIC_EXPLANATION = {
  why: 'This is one of the signs we check to judge how safely the site handles your information.',
  whatToDo: 'Take extra care before entering personal or payment details here.',
};

/** True if `checkId` has its own explanation. */
export function hasExplanation(checkId) {
  return Object.hasOwn(EXPLANATIONS, checkId);
}

/** @returns {{ why: string, whatToDo: string }} plain-English text for a check id */
export function explain(checkId) {
  const id = String(checkId ?? '');
  if (hasExplanation(id)) return EXPLANATIONS[id];
  return GENERIC_EXPLANATION;
}
