# Check an electrical certificate

Scan the QR code on a New Zealand electrical certificate (CoC, ESC, RoI and others) issued with Signed Off, and this page shows the certificate's details exactly as they were signed.

The QR code carries the details and a digital signature, and your browser checks that signature. The page also asks the Signed Off server about the certificate: who issued it, and whether it still stands or has been voided. It sends the certificate's code to do that. No certificate data is stored on this site.

What a "Genuine" result means: the details haven't been changed since they were signed with the key shown. To be sure who issued it, ask the electrician which key is theirs, or check their registration on the [EWRB public register](https://kete.mbie.govt.nz/EW/). This page doesn't replace WorkSafe's high-risk database for inspected work.

## Quotes and invoices (quote.html)

A business using Signed Off can send a customer a link to a quote or an invoice. The link opens `quote.html`, which shows the document and, for a quote, lets the customer accept it (with their name and a signature) or decline it.

The link's code is after the `#`, so it is never sent to this web host. The page sends the code to the business's Signed Off database to fetch the document, and sends the customer's decision there when they accept or decline. Nothing is stored on this site. The page's source is `app/share.html` in the Signed Off repository.
