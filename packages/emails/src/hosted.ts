import { iconImage, LOGO_IMAGES } from "./brand.js";
import { SECTION_ICONS } from "./icon.js";

/**
 * The pictures the website serves, for the emails whose sender takes no attachments (the sign-in service's code
 * emails). A sent email names them for years: never rename or remove one.
 */
export const hostedPictures = (): { file: string; content: Buffer }[] =>
  [
    { name: "logo", image: LOGO_IMAGES[0]! },
    { name: "invite-brand", image: iconImage(SECTION_ICONS["Your account"], "brand") },
  ].map(({ name, image }) => ({
    file: `apps/site/public/email/${name}.png`,
    content: Buffer.from(image.content, "base64"),
  }));
