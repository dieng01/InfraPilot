import "./globals.css";

export const metadata = {
  title: "InfraPilot",
  description: "Internal server and application operations",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
