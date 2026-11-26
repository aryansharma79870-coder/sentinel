import { useEffect, useRef } from "react";
import { animate, motion, useInView, useMotionValue, useTransform } from "framer-motion";

export const EASE = [0.16, 1, 0.3, 1];

/** Fades and lifts its children into place the first time they scroll into view. */
export function Reveal({ children, delay = 0, y = 22, className = "", as = "div" }) {
  const M = motion[as] || motion.div;
  return (
    <M className={className}
       initial={{ opacity: 0, y }}
       whileInView={{ opacity: 1, y: 0 }}
       viewport={{ once: true, margin: "-60px" }}
       transition={{ duration: 0.9, ease: EASE, delay }}>
      {children}
    </M>
  );
}

/** Staggered container: each direct <Item> arrives a beat after the last. */
export const stagger = {
  hidden: {},
  show: { transition: { staggerChildren: 0.08, delayChildren: 0.05 } },
};
export const item = {
  hidden: { opacity: 0, y: 18 },
  show: { opacity: 1, y: 0, transition: { duration: 0.8, ease: EASE } },
};

/** A number that counts up smoothly when it first appears, and glides when it changes. */
export function CountUp({ value, className = "", duration = 1.4 }) {
  const ref = useRef(null);
  const inView = useInView(ref, { once: true });
  const mv = useMotionValue(0);
  const text = useTransform(mv, (v) => Math.round(v).toLocaleString());
  useEffect(() => {
    if (!inView || value === null || value === undefined) return undefined;
    const c = animate(mv, value, { duration, ease: EASE });
    return () => c.stop();
  }, [inView, value, mv, duration]);
  return <motion.span ref={ref} className={className}>{value === null || value === undefined ? "…" : text}</motion.span>;
}

/** Splits a headline into words that rise in one after another. */
export function Headline({ text, className = "", delay = 0 }) {
  const words = String(text).split(" ");
  return (
    <span className={className} aria-label={text}>
      {words.map((w, i) => (
        <span key={i} className="inline-block overflow-hidden pb-[0.08em] align-bottom" aria-hidden="true">
          <motion.span className="inline-block"
                       initial={{ y: "105%" }} animate={{ y: "0%" }}
                       transition={{ duration: 0.9, ease: EASE, delay: delay + i * 0.05 }}>
            {w}{i < words.length - 1 ? " " : ""}
          </motion.span>
        </span>
      ))}
    </span>
  );
}
