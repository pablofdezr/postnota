// Reads a postcifra public key and encrypts a text for it. tests/interop.rs opens the result.
import { seal } from "../../static/postcifra.js";
const input = await new Response(process.stdin).text();
const pub = Uint8Array.from(atob(input.replace(/-----.*-----/g, "").replace(/\s/g, "")), (c) => c.charCodeAt(0));
process.stdout.write(await seal(new TextEncoder().encode(process.argv[2]), pub.slice(1, 1601)));
