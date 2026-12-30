import React from "react";

export function ProfileView({ bioHtml }: { bioHtml: string }) {
  // TRUE POSITIVE: Unsanitized dangerouslySetInnerHTML (XSS)
  return <div dangerouslySetInnerHTML={{ __html: bioHtml }} />;
}

export function redirectHandler(req: any, res: any) {
  // TRUE POSITIVE: Unvalidated Open Redirect
  return res.redirect(req.query.next);
}
