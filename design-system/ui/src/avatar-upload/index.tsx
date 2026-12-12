import { useId, useRef, useState, type ComponentProps } from "react";
import { cn } from "cn";
import { ImageIcon, Upload } from "lucide-react";
import { Avatar, AvatarFallback, AvatarImage } from "../avatar";
import { Button } from "../button";

/** "Dana Levi" -> "DL", "dana@acme.example" -> "D", "acme-api" -> "AA". At most two letters, upper case. */
export function initials(name: string): string {
  const words = name
    .replace(/@.*$/, "")
    .split(/[\s._-]+/)
    .filter(Boolean);
  const letters = (words.length > 1 ? [words[0]!, words[words.length - 1]!] : words.slice(0, 1)).map((w) =>
    Array.from(w)[0]!.toUpperCase(),
  );
  return letters.join("") || "?";
}

export interface PictureOptions {
  /**
   * Width and height of the square, in pixels.
   * @default 256
   */
  size?: number;
  /**
   * Largest data URL to return, in characters. A smaller quality is tried until it fits.
   * @default 87000
   */
  maxChars?: number;
}

/**
 * Crops an image file to its centre square, scales it to `size` and encodes it again (WebP, else JPEG), so only
 * pixels leave the browser: no camera or location metadata. Rejects with a message to show when the file is not an
 * image the browser can read, or cannot be made small enough.
 */
export async function squarePicture(file: Blob, { size = 256, maxChars = 87_000 }: PictureOptions = {}) {
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new Error("That file is not an image this browser can read.");
  }
  const side = Math.min(bitmap.width, bitmap.height);
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = size;
  const g = canvas.getContext("2d");
  if (!g) throw new Error("This browser cannot prepare the picture.");
  g.imageSmoothingQuality = "high";
  // JPEG has no transparency: a transparent logo sits on white, not black.
  g.fillStyle = "#fff";
  g.fillRect(0, 0, size, size);
  g.drawImage(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side, 0, 0, size, size);
  bitmap.close();
  for (const type of ["image/webp", "image/jpeg"]) {
    for (const quality of [0.9, 0.8, 0.65, 0.5]) {
      const url = canvas.toDataURL(type, quality);
      if (url.startsWith(`data:${type};`) && url.length <= maxChars) return url;
    }
  }
  throw new Error("The picture is too detailed to store. Try a simpler image.");
}

export interface PictureAvatarProps extends Omit<ComponentProps<typeof Avatar>, "children"> {
  /** Whose picture: a user's or a project's name. Its initials show when there is no picture, and it is the alt text. */
  name: string;
  /** The picture's URL (an image data URL from the API); none shows the initials. */
  src?: string | null;
  /**
   * A circle for a person, a rounded square for a project or workspace.
   * @default "circle"
   */
  shape?: "circle" | "square";
}

// A picture with the name's initials as its fallback: users in the sidebar and member lists, projects in the switcher.
export function PictureAvatar({ name, src, shape = "circle", className, ...props }: PictureAvatarProps) {
  const square = shape === "square";
  const mark = initials(name);
  return (
    <Avatar data-shape={shape} className={cn(square && "rounded-md after:rounded-md", className)} {...props}>
      {src ? <AvatarImage src={src} alt={name} className={cn(square && "rounded-md")} /> : null}
      <AvatarFallback aria-label={src || mark === "?" ? undefined : name} className={cn(square && "rounded-md")}>
        {/* No letters to show (a form not filled in yet): an image mark, not made-up initials. */}
        {mark === "?" ? <ImageIcon aria-hidden className="size-[45%] text-muted-foreground" /> : mark}
      </AvatarFallback>
    </Avatar>
  );
}

export interface AvatarUploadProps {
  /** Whose picture it is (a user's or project's name): the initials shown without one, and the alt text. */
  name: string;
  /** The current picture's URL, if any. */
  src?: string | null;
  /**
   * A circle for a person, a rounded square for a project or workspace.
   * @default "circle"
   */
  shape?: "circle" | "square";
  /**
   * Text under the buttons.
   * @default "PNG, JPG or WebP. It is cropped to a square."
   */
  hint?: string;
  /**
   * Largest file accepted, in bytes, before it is scaled down.
   * @default 10485760
   */
  maxSize?: number;
  /** Size and length of the picture handed to `onChange`; see `squarePicture`. */
  picture?: PictureOptions;
  /** Shows the upload button as busy, while the parent saves. */
  busy?: boolean;
  /** Turns the buttons off, for someone who cannot change the picture. */
  disabled?: boolean;
  /** Error message under the buttons, for a save the parent made. A refused file shows its own message first. */
  error?: string;
  /** Called with the cropped, scaled picture as an image data URL. */
  onChange?: (dataUrl: string) => void;
  /** Called by the Remove button, shown only while there is a picture. */
  onRemove?: () => void;
}

const MB = 1024 * 1024;
const TYPES = ["image/png", "image/jpeg", "image/webp"];

// A picture with Upload and Remove beside it. The chosen file (picked, or dropped on the picture) is cropped to a
// square and re-encoded in the browser before `onChange` sees it, so what is stored is small and carries no metadata.
export function AvatarUpload({
  name,
  src,
  shape = "circle",
  hint = "PNG, JPG or WebP. It is cropped to a square.",
  maxSize = 10 * MB,
  picture,
  busy = false,
  disabled = false,
  error,
  onChange,
  onRemove,
}: AvatarUploadProps) {
  const input = useRef<HTMLInputElement>(null);
  const [refused, setRefused] = useState<string>();
  const [working, setWorking] = useState(false);
  const [over, setOver] = useState(false);
  const id = useId();
  const off = disabled || busy || working;
  const problem = refused || error;
  const take = async (file: File | undefined) => {
    if (!file || off) return;
    if (!TYPES.includes(file.type)) return setRefused("Use a PNG, JPG or WebP image.");
    if (file.size > maxSize) return setRefused(`The file is over ${Math.round(maxSize / MB)} MB.`);
    setWorking(true);
    try {
      const url = await squarePicture(file, picture);
      setRefused(undefined);
      onChange?.(url);
    } catch (e) {
      setRefused(e instanceof Error ? e.message : String(e));
    } finally {
      setWorking(false);
    }
  };
  return (
    <div data-slot="avatar-upload" className="flex items-center gap-4">
      <div
        className={cn(
          "shrink-0 rounded-full",
          shape === "square" && "rounded-md",
          over && "ring-2 ring-ring ring-offset-2",
        )}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(!off);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          void take(e.dataTransfer.files[0]);
        }}
      >
        <PictureAvatar name={name} src={src} shape={shape} className="size-16 text-lg" />
      </div>
      <div className="flex min-w-0 flex-col gap-1.5">
        <div className="flex flex-wrap gap-2">
          <input
            ref={input}
            type="file"
            className="sr-only"
            tabIndex={-1}
            accept={TYPES.join(",")}
            disabled={off}
            aria-label={name.trim() ? `Upload a picture for ${name}` : "Upload a picture"}
            onChange={(e) => {
              void take(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={off}
            aria-describedby={problem ? `${id}-note` : `${id}-hint`}
            onClick={() => input.current?.click()}
          >
            <Upload />
            {busy || working ? "Uploading..." : src ? "Change picture" : "Upload picture"}
          </Button>
          {src && onRemove ? (
            <Button type="button" variant="ghost" size="sm" disabled={off} onClick={onRemove}>
              Remove
            </Button>
          ) : null}
        </div>
        {problem ? (
          <span id={`${id}-note`} className="text-sm font-medium text-(--destructive-text)" role="alert">
            {problem}
          </span>
        ) : (
          <span id={`${id}-hint`} className="text-sm text-muted-foreground">
            {hint}
          </span>
        )}
      </div>
    </div>
  );
}
