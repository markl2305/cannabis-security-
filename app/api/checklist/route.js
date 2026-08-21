import { NextResponse } from "next/server";
import { rateLimit, getClientIp, escapeHtml, escapeSubject, isPlausibleEmail } from "@/lib/mail-guard";
import { Resend } from "resend";

const resendApiKey = process.env.RESEND_API_KEY;
const resend = resendApiKey ? new Resend(resendApiKey) : null;

const CHECKLIST_URL =
  process.env.CHECKLIST_URL ||
  "https://security.callordut.com/Cannabis%20Facility%20Security%20Readiness%20Checklist.pdf";

export async function POST(req) {
  // ⚠ VOLUME BOUND (audit F-0056) — fixed-window, per-isolate, per-IP. Bounds one noisy
  // sender; does nothing against a distributed one. The recipient authority is removed at
  // the autoresponder below, not here.
  const ip = getClientIp(req.headers);
  const ipGate = rateLimit(`checklist:ip:${ip}`, 5, 60_000);
  if (!ipGate.allowed) {
    return NextResponse.json(
      { ok: false, message: "Too many requests. Please try again shortly." },
      { status: 429, headers: { "Retry-After": String(Math.ceil((ipGate.resetAt - Date.now()) / 1000)) } }
    );
  }
  try {
    const body = await req.json();

    const name = body?.name?.trim() || "";
    const email = body?.email?.trim() || "";
    const state = body?.state?.trim() || "";
    const facilityType = body?.facilityType?.trim() || "";
    const needs = body?.needs?.trim() || "";

    if (!name || !email) {
      return NextResponse.json({ ok: false, message: "Name and email are required." }, { status: 400 });
    }

    if (!resend) {
      return NextResponse.json(
        {
          ok: false,
          message: "Email service not configured. Please add RESEND_API_KEY and try again.",
        },
        { status: 500 }
      );
    }

    const fromAddress = process.env.LEAD_FROM_EMAIL || "mark@mail.callordut.com";
    const toAddress = process.env.LEAD_TO_EMAIL || "mark@mail.callordut.com";

    // ⚠ ESCAPED 2026-08-22, audit F-0066. Caller-supplied, previously raw.
    const html = `
      <h2>Checklist Request</h2>
      <p><strong>Name:</strong> ${escapeHtml(name)}</p>
      <p><strong>Email:</strong> ${escapeHtml(email)}</p>
      <p><strong>State:</strong> ${escapeHtml(state || "Not provided")}</p>
      <p><strong>Facility Type:</strong> ${escapeHtml(facilityType || "Not provided")}</p>
      <p><strong>Needs:</strong><br/>${escapeHtml(needs || "Not provided", 2000).replace(/\n/g, "<br/>")}</p>
      <p><strong>Source:</strong> Cannabis Checklist Form (security.callordut.com)</p>
      <p><strong>Checklist URL:</strong> <a href="${CHECKLIST_URL}">${CHECKLIST_URL}</a></p>
    `;

    // ⛔⛔ THE CALLER-SUPPLIED ADDRESS IS GONE FROM THIS SEND (audit F-0069).
    // This was `Array.from(new Set([toAddress, email].filter(Boolean)))` — so the notification
    // went to the internal inbox AND to whatever address the anonymous caller typed, carrying
    // the raw HTML above, and it ran BEFORE the isPlausibleEmail gate forty lines below. That
    // is the arbitrary-recipient primitive F-0056 was filed for, still open on this route after
    // the remediation that claimed to close it: attacker content, attacker recipient, our
    // sending domain, in one unvalidated call.
    // Removing `email` here loses NOTHING: the requester's copy is the separate, validated,
    // per-recipient-windowed autoresponder below, which is what actually delivers the checklist.
    const recipients = [toAddress];

    const { data, error } = await resend.emails.send({
      from: fromAddress,
      to: recipients,
      // reply_to validated before use; an unusable value drops the header, never the lead.
      ...(isPlausibleEmail(email) ? { reply_to: email } : {}),
      subject: escapeSubject(`Checklist Request — ${name}`),
      html,
    });

    if (error || !data?.id) {
      console.error("Resend error (checklist):", error);
      return NextResponse.json(
        { ok: false, message: "We couldn't send the checklist right now. Please try again shortly." },
        { status: 502 }
      );
    }

    // Autoresponder: the ONLY caller-named recipient on this route (audit F-0056).
    // Validated, and windowed per-recipient so the same victim cannot be mailed
    // repeatedly from rotating sources.
    if (!isPlausibleEmail(email)) {
      return NextResponse.json({ ok: true }, { status: 200 });
    }
    if (!rateLimit(`checklist:to:${String(email).toLowerCase()}`, 3, 3_600_000).allowed) {
      return NextResponse.json({ ok: true }, { status: 200 });
    }

    // Send a direct checklist email to the requester only
    await resend.emails.send({
      from: fromAddress,
      to: email,
      subject: "Your Cannabis Security Checklist",
      html: `
        <p>Hi ${escapeHtml(name.split(" ")[0] || "there", 60)},</p>
        <p>Here is your Cannabis Security Inspection Checklist:</p>
        <p><a href="${CHECKLIST_URL}">${CHECKLIST_URL}</a></p>
        <p>If you’d like us to review your facility for compliance, reply here or book a free assessment on our site.</p>
        <p>— CalLord Unified Technologies</p>
      `,
    });

    return NextResponse.json({ ok: true }, { status: 200 });
  } catch (err) {
    console.error("Checklist API error:", err);
    return NextResponse.json(
      { ok: false, message: "Server error. Please try again shortly." },
      { status: 500 }
    );
  }
}
