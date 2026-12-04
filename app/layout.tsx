import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Aurabyte Radar · Alertas de seguridad",
  description: "Consulta avisos de vulnerabilidades de fuentes oficiales y configura tus notificaciones.",
  icons: { icon: "/favicon.svg" },
  referrer: "no-referrer",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="es"><body>{children}</body></html>;
}
