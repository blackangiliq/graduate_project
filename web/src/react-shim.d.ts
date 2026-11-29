// Minimal type declarations for the parts of React this interface uses, so that
// `npm run check` can type-check the code without downloading @types/react.
declare module "react" {
  export type ReactNode = ReactElement | string | number | boolean | null | undefined | ReactNode[];
  export interface ReactElement {
    type: unknown;
    props: unknown;
    key: string | null;
  }
  export type SetStateAction<S> = S | ((prev: S) => S);
  export type Dispatch<A> = (value: A) => void;
  export interface MutableRefObject<T> {
    current: T;
  }
  export interface RefObject<T> {
    current: T | null;
  }
  export type FC<P = {}> = (props: P & { children?: ReactNode }) => ReactElement | null;
  export interface Context<T> {
    Provider: FC<{ value: T; children?: ReactNode }>;
  }
  export function createContext<T>(value: T): Context<T>;
  export function useContext<T>(context: Context<T>): T;
  export function useState<S>(initial: S | (() => S)): [S, Dispatch<SetStateAction<S>>];
  export function useEffect(effect: () => void | (() => void), deps?: readonly unknown[]): void;
  export function useLayoutEffect(effect: () => void | (() => void), deps?: readonly unknown[]): void;
  export function useMemo<T>(factory: () => T, deps: readonly unknown[]): T;
  export function useCallback<T extends (...args: never[]) => unknown>(fn: T, deps: readonly unknown[]): T;
  export function useRef<T>(initial: T): MutableRefObject<T>;
  export function useRef<T>(initial: T | null): RefObject<T>;
  export function useId(): string;
  export function useDeferredValue<T>(value: T): T;
  export function useTransition(): [boolean, (fn: () => void) => void];
  export function memo<P>(component: FC<P>): FC<P>;
  export const Fragment: unique symbol;
  export const StrictMode: FC<{}>;
  export interface ChangeEvent<T = HTMLInputElement> {
    target: T;
    currentTarget: T;
  }
  export interface KeyboardEvent<T = Element> extends globalThis.KeyboardEvent {
    currentTarget: EventTarget & T;
  }
  export interface MouseEvent<T = Element> extends globalThis.MouseEvent {
    currentTarget: EventTarget & T;
  }
  export interface DragEvent<T = Element> extends globalThis.DragEvent {
    currentTarget: EventTarget & T;
  }
  export interface FormEvent<T = Element> extends Event {
    currentTarget: EventTarget & T;
  }
  export type CSSProperties = Record<string, string | number | undefined>;
  const React: {
    StrictMode: FC<{}>;
    Fragment: unique symbol;
  };
  export default React;
}

declare module "react-dom/client" {
  export function createRoot(element: Element): { render(node: unknown): void };
}

declare module "react/jsx-runtime" {
  export const jsx: unknown;
  export const jsxs: unknown;
  export const Fragment: unknown;
}

declare namespace JSX {
  type Element = import("react").ReactElement;
  interface ElementChildrenAttribute {
    children: {};
  }
  interface IntrinsicAttributes {
    key?: string | number | null;
  }
  interface IntrinsicElements {
    [name: string]: any; // eslint-disable-line @typescript-eslint/no-explicit-any
  }
}
