package bot

import (
	"html"
	"strconv"
	"strings"
)

// sha256K are the SHA-256 round constants embedded in the interstitial's
// script (a test checks them against their definition).
var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

var sha256KJS = func() string {
	parts := make([]string, len(sha256K))
	for i, k := range sha256K {
		parts[i] = "0x" + strconv.FormatUint(uint64(k), 16)
	}
	return strings.Join(parts, ",")
}()

// solverJS finds the smallest nonce n such that SHA-256(C + n) has at least
// D leading zero bits and submits the form. It carries its own SHA-256
// because crypto.subtle is unavailable on plain-HTTP pages, and yields to
// the event loop every 4096 attempts.
const solverJS = `(function(){"use strict";
var C="{{C}}",D={{D}},K=[{{K}}],f=document.getElementById("f");
function R(x,n){return (x>>>n)|(x<<(32-n));}
function sha(s){var m=[],i,t,l;
for(i=0;i<s.length;i++)m.push(s.charCodeAt(i)&255);
l=m.length*8;m.push(128);while(m.length%64!==56)m.push(0);
m.push(0,0,0,0,(l>>>24)&255,(l>>>16)&255,(l>>>8)&255,l&255);
var h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],w=new Array(64);
for(i=0;i<m.length;i+=64){
for(t=0;t<16;t++)w[t]=(m[i+4*t]<<24)|(m[i+4*t+1]<<16)|(m[i+4*t+2]<<8)|m[i+4*t+3];
for(t=16;t<64;t++){var x=w[t-15],y=w[t-2];w[t]=(w[t-16]+(R(x,7)^R(x,18)^(x>>>3))+w[t-7]+(R(y,17)^R(y,19)^(y>>>10)))|0;}
var a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],g=h[5],j=h[6],k=h[7];
for(t=0;t<64;t++){
var t1=(k+(R(e,6)^R(e,11)^R(e,25))+((e&g)^(~e&j))+K[t]+w[t])|0;
var t2=((R(a,2)^R(a,13)^R(a,22))+((a&b)^(a&c)^(b&c)))|0;
k=j;j=g;g=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
h[0]=(h[0]+a)|0;h[1]=(h[1]+b)|0;h[2]=(h[2]+c)|0;h[3]=(h[3]+d)|0;
h[4]=(h[4]+e)|0;h[5]=(h[5]+g)|0;h[6]=(h[6]+j)|0;h[7]=(h[7]+k)|0;}
return h;}
function lz(h){var z=0;for(var i=0;i<8;i++){if(h[i]===0){z+=32;continue;}return z+Math.clz32(h[i]);}return z;}
var n=0;
function run(){for(var i=0;i<4096;i++,n++){if(lz(sha(C+n))>=D){f.elements.n.value=String(n);f.submit();return;}}setTimeout(run,0);}
run();})();`

const pageHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checking your browser</title>
<style>body{font-family:system-ui,sans-serif;max-width:36em;margin:4em auto;padding:0 1em;color:#222}</style>
</head><body>
<h1>Checking your browser</h1>
<p id="s">This takes a moment and happens once. You will be redirected automatically.</p>
<noscript><p>JavaScript is required to continue.</p></noscript>
<form id="f" method="POST" action="{{ACTION}}">
<input type="hidden" name="{{FE}}" value="{{EXP}}">
<input type="hidden" name="{{FS}}" value="{{SALT}}">
<input type="hidden" name="{{FN}}" value="">
<input type="hidden" name="{{FU}}" value="{{URL}}">
</form>
<p><small>Request ID: {{RID}}</small></p>
<script nonce="{{NONCE}}">{{SCRIPT}}</script>
</body></html>
`

// Page renders the challenge interstitial for ch. returnURL is where the
// visitor goes after solving it (it must pass SafeReturnURL, otherwise "/"
// is used); scriptNonce is the CSP nonce of the inline script (see CSP);
// requestID is shown for support.
func Page(ch Challenge, returnURL, scriptNonce, requestID string) []byte {
	if u, ok := SafeReturnURL(returnURL); ok {
		returnURL = u
	} else {
		returnURL = "/"
	}
	script := strings.NewReplacer(
		"{{C}}", jsSafe(ch.Value),
		"{{D}}", strconv.Itoa(ch.Difficulty),
		"{{K}}", sha256KJS,
	).Replace(solverJS)
	page := strings.NewReplacer(
		"{{ACTION}}", VerifyPath,
		"{{FE}}", FieldExpires,
		"{{FS}}", FieldSalt,
		"{{FN}}", FieldNonce,
		"{{FU}}", FieldURL,
		"{{EXP}}", strconv.FormatInt(ch.Expires, 10),
		"{{SALT}}", html.EscapeString(ch.Salt),
		"{{URL}}", html.EscapeString(returnURL),
		"{{RID}}", html.EscapeString(requestID),
		"{{NONCE}}", html.EscapeString(scriptNonce),
		"{{SCRIPT}}", script,
	).Replace(pageHTML)
	return []byte(page)
}

// Script returns the solver script for ch alone (for tests).
func Script(ch Challenge) string {
	return strings.NewReplacer("{{C}}", jsSafe(ch.Value), "{{D}}", strconv.Itoa(ch.Difficulty), "{{K}}", sha256KJS).Replace(solverJS)
}

// CSP returns the Content-Security-Policy of the interstitial: nothing but
// the nonce'd inline script and inline styles, the form may post only to
// this origin, and the page may not be framed.
func CSP(scriptNonce string) string {
	return "default-src 'none'; script-src 'nonce-" + scriptNonce + "'; style-src 'unsafe-inline'; " +
		"form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
}

// jsSafe keeps only hexadecimal characters (challenge values are hex), so a
// value can never break out of its JavaScript string literal.
func jsSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'f' {
			return r
		}
		return -1
	}, s)
}
