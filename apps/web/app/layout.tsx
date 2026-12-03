import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import { ApiStatus } from "../features/health/api-status";
import "./globals.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "MORN1NGST4R",
  description: "Evidence-driven security assessment, with human-verified findings.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <a href="#main-content" className="skip-link">
          Skip to main content
        </a>
        <header className="shell-header">
          <div className="shell-header-inner">
            <Link href="/" className="brand-mark">
              <span className="brand-wordmark">
                MORN1NGST4R<span className="brand-accent-dot" aria-hidden="true">.</span>
              </span>
            </Link>
            <nav aria-label="Primary" className="shell-nav">
              <Link href="/" className="shell-nav-link">
                Overview
              </Link>
              <Link href="/login" className="shell-nav-link">
                Sign In
              </Link>
              <Link href="/bootstrap" className="shell-nav-link">
                Bootstrap
              </Link>
              <Link href="/recovery" className="shell-nav-link">
                Recovery
              </Link>
              <Link href="/account" className="shell-nav-link">
                Account
              </Link>
              <Link href="/workflow" className="shell-nav-link">
                Workflow
              </Link>
              <ApiStatus />
            </nav>
          </div>
        </header>
        {children}
      </body>
    </html>
  );
}
