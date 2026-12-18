"use client";

import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import type { PointerEvent as ReactPointerEvent } from 'react';
import type { LocaleCode } from '@/i18n/messages';
import type { BrowserCloakExecution } from '@/detection/environment-runtime';
import { isAppWindowHidden, subscribeAppVisibility } from '@/detection/page-visibility';

function subscribeMotion(listener: () => void) {
  const media = window.matchMedia('(prefers-reduced-motion: reduce)');
  media.addEventListener('change', listener);
  const unsubscribeVisibility = subscribeAppVisibility(listener);
  return () => {
    media.removeEventListener('change', listener);
    unsubscribeVisibility();
  };
}

const canAnimate = () => !isAppWindowHidden() && !window.matchMedia('(prefers-reduced-motion: reduce)').matches;

type LatLon = { lat: number; lon: number };

const TIMEZONE_COORDS: Record<string, LatLon> = {
  'America/Los_Angeles': { lat: 34.05, lon: -118.24 },
  'America/New_York': { lat: 40.71, lon: -74.01 },
  'America/Chicago': { lat: 41.88, lon: -87.63 },
  'America/Denver': { lat: 39.74, lon: -104.99 },
  'America/Toronto': { lat: 43.65, lon: -79.38 },
  'America/Vancouver': { lat: 49.28, lon: -123.12 },
  'America/Sao_Paulo': { lat: -23.55, lon: -46.63 },
  'Europe/London': { lat: 51.51, lon: -0.13 },
  'Europe/Frankfurt': { lat: 50.11, lon: 8.68 },
  'Europe/Berlin': { lat: 52.52, lon: 13.4 },
  'Europe/Paris': { lat: 48.86, lon: 2.35 },
  'Europe/Amsterdam': { lat: 52.37, lon: 4.9 },
  'Europe/Dublin': { lat: 53.35, lon: -6.26 },
  'Europe/Zurich': { lat: 47.37, lon: 8.54 },
  'Asia/Tokyo': { lat: 35.68, lon: 139.69 },
  'Asia/Seoul': { lat: 37.57, lon: 126.98 },
  'Asia/Singapore': { lat: 1.35, lon: 103.82 },
  'Asia/Taipei': { lat: 25.03, lon: 121.56 },
  'Asia/Hong_Kong': { lat: 22.32, lon: 114.17 },
  'Asia/Shanghai': { lat: 31.23, lon: 121.47 },
  'Australia/Sydney': { lat: -33.87, lon: 151.21 },
  'Pacific/Auckland': { lat: -36.85, lon: 174.76 },
};

const COUNTRY_COORDS: Record<string, LatLon> = {
  US: { lat: 37.77, lon: -122.42 },
  JP: { lat: 35.68, lon: 139.69 },
  SG: { lat: 1.35, lon: 103.82 },
  GB: { lat: 51.51, lon: -0.13 },
  DE: { lat: 50.11, lon: 8.68 },
  FR: { lat: 48.86, lon: 2.35 },
  NL: { lat: 52.37, lon: 4.9 },
  KR: { lat: 37.57, lon: 126.98 },
  TW: { lat: 25.03, lon: 121.56 },
  CA: { lat: 43.65, lon: -79.38 },
  AU: { lat: -33.87, lon: 151.21 },
  IE: { lat: 53.35, lon: -6.26 },
  CH: { lat: 47.37, lon: 8.54 },
};

function resolveCoords(timezone: string | null, countryCode?: string | null): LatLon {
  if (timezone && TIMEZONE_COORDS[timezone]) return TIMEZONE_COORDS[timezone];
  if (countryCode && COUNTRY_COORDS[countryCode.toUpperCase()]) return COUNTRY_COORDS[countryCode.toUpperCase()];
  return { lat: 34.05, lon: -118.24 };
}

function toUnitXYZ({ lat, lon }: LatLon) {
  const phi = ((90 - lat) * Math.PI) / 180;
  const theta = ((lon + 180) * Math.PI) / 180;
  return {
    x: -Math.sin(phi) * Math.cos(theta),
    y: Math.cos(phi),
    z: Math.sin(phi) * Math.sin(theta),
  };
}

function formatClock(timeZone: string | null): string {
  try {
    return new Intl.DateTimeFormat('en-GB', {
      ...(timeZone ? { timeZone } : {}),
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(new Date());
  } catch {
    return new Date().toLocaleTimeString([], { hour12: false });
  }
}

function formatUtcOffset(timeZone: string | null): string {
  if (!timeZone) return '';
  try {
    const parts = new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'shortOffset' }).formatToParts(new Date());
    const offset = parts.find((part) => part.type === 'timeZoneName')?.value ?? '';
    return offset.replace('GMT', 'UTC');
  } catch {
    return '';
  }
}

// 预计算斐波那契球面点阵，避免每次渲染重复生成。
const SPHERE_POINTS = Array.from({ length: 240 }, (_, i) => {
  const y = 1 - (i / 239) * 2;
  const r = Math.sqrt(Math.max(0, 1 - y * y));
  const theta = Math.PI * (3 - Math.sqrt(5)) * i;
  return { x: Math.cos(theta) * r, y, z: Math.sin(theta) * r };
});

function easeInOutCubic(x: number): number {
  return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2;
}

function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

type CrabDrawOptions = {
  alpha?: number;
  blink?: boolean;
  armsUp?: number;
  walkPhase?: number;
};

// 纯 Canvas 绘制像素风 Claude 小螃蟹（不引入额外图片依赖，小尺寸下轮廓清晰）
function drawClaudeCrab(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  scale: number,
  opts: CrabDrawOptions = {}
) {
  const { alpha = 1, blink = false, armsUp = 0, walkPhase = 0 } = opts;

  ctx.save();
  ctx.globalAlpha = alpha;

  const p = 2.15 * scale;
  const ox = x - 6 * p;
  const oy = y - 3.5 * p;

  const bodyColor = '#d97757';
  const hiColor = '#ea987a';
  const darkColor = '#b85839';
  const eyeColor = '#1a1614';

  const rect = (col: number, row: number, w: number, h: number, color: string) => {
    ctx.fillStyle = color;
    ctx.fillRect(ox + col * p, oy + row * p, w * p + 0.35, h * p + 0.35);
  };

  // 躯干与顶部高光/底部微阴影
  rect(2, 0, 8, 5, bodyColor);
  rect(2, 0, 8, 0.7, hiColor);
  rect(2, 4.3, 8, 0.7, darkColor);

  // 两侧小钳/手臂（进入球内时略微抬起）
  const armRow = 2 - armsUp * 0.65;
  rect(0, armRow, 2, 1.3, bodyColor);
  rect(10, armRow, 2, 1.3, bodyColor);

  // 底部四条小腿
  const legShiftA = Math.sin(walkPhase) * 0.32;
  const legShiftB = -legShiftA;
  rect(2.2, 5, 1.15, 1.8 + legShiftA, darkColor);
  rect(4.2, 5, 1.15, 1.8 + legShiftB, darkColor);
  rect(6.65, 5, 1.15, 1.8 + legShiftA, darkColor);
  rect(8.65, 5, 1.15, 1.8 + legShiftB, darkColor);

  // 双眼（偶发自然眨眼）
  if (blink) {
    rect(3.4, 2.0, 1.2, 0.45, eyeColor);
    rect(7.4, 2.0, 1.2, 0.45, eyeColor);
  } else {
    rect(3.4, 1.4, 1.15, 1.35, eyeColor);
    rect(7.45, 1.4, 1.15, 1.35, eyeColor);
  }

  ctx.restore();
}

export type ProtectionFlowProps = {
  locale: LocaleCode;
  connected: boolean;
  protectionEnabled: boolean;
  circuitBreakActive?: boolean;
  guardUnverified?: boolean;
  guardBlocking?: boolean;
  starting: boolean;
  stopping: boolean;
  timezoneMismatch: boolean;
  hasError: boolean;
  exitLabel: string | null;
  exitCity?: string | null;
  exitCountryCode?: string | null;
  exitIp: string | null;
  proxyPort: string | number | null;
  targetTimezone: string | null;
  systemTimezone: string | null;
  browserCloak?: BrowserCloakExecution | null;
  onOpenProxy: () => void;
  onOpenTests: () => void;
  onOpenCompare: () => void;
};

export function ProtectionFlow(props: ProtectionFlowProps) {
  const {
    locale,
    connected,
    protectionEnabled,
    circuitBreakActive = false,
    starting,
    stopping,
    timezoneMismatch,
    hasError,
    exitLabel,
    exitCity,
    exitCountryCode,
    targetTimezone,
    systemTimezone,
    onOpenProxy,
    onOpenTests,
    onOpenCompare,
  } = props;

  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const motion = useSyncExternalStore(subscribeMotion, canAnimate, () => false);
  const transitioning = starting || stopping;
  const active = protectionEnabled && connected && !stopping && !circuitBreakActive;
  const guardUnknown = !connected || props.guardUnverified;
  const guardAllowed = active && !props.guardBlocking;
  const guardBadge = guardUnknown
    ? text('未确认', 'Unverified')
    : circuitBreakActive
      ? text('硬熔断拦截', 'Breaker blocked')
      : guardAllowed
        ? text('已放行', 'Allowed')
        : text('拦截中', 'Blocking');
  const guardLabel = guardUnknown
    ? text('本地拦截状态待确认', 'Local blocking status is unverified')
    : circuitBreakActive
      ? text('出口硬熔断已合闸，等待确认锚点', 'Exit circuit breaker engaged; confirm anchor')
      : guardAllowed
        ? text('受保护通道已就绪', 'Protected session ready')
        : text('Claude 直连已阻断', 'Direct Claude access blocked');

  // 实时时钟（客户端每秒更新；窗口隐藏到托盘时暂停更新以减少后台重渲染）
  const [clockText, setClockText] = useState<string>('--:--:--');
  const [utcOffset, setUtcOffset] = useState<string>('');
  useEffect(() => {
    const update = () => {
      if (isAppWindowHidden()) return;
      if (active && targetTimezone) {
        setClockText(formatClock(targetTimezone));
        setUtcOffset(formatUtcOffset(targetTimezone));
      } else {
        setClockText(formatClock(null));
        setUtcOffset('');
      }
    };
    update();
    const timer = window.setInterval(update, 1000);
    const unsubVisibility = subscribeAppVisibility(() => {
      if (!isAppWindowHidden()) update();
    });
    return () => {
      window.clearInterval(timer);
      unsubVisibility();
    };
  }, [active, targetTimezone]);

  const canvasRef = useRef<HTMLCanvasElement>(null);
  const scheduleFrameRef = useRef<(() => void) | null>(null);
  const [dragging, setDragging] = useState(false);

  // 3D 交互状态保存在 ref 中，保证 60fps 渲染不触发 React 重渲染。
  const stateRef = useRef({
    active,
    motion,
    rotY: 0.55,
    tiltX: 0.26,
    velY: 0,
    velX: 0,
    hoverX: 0,
    hoverY: 0,
    hovering: false,
    dragging: false,
    dragMoved: false,
    lastX: 0,
    lastY: 0,
    mix: active ? 1 : 0,
    burst: 0,
    phase: 0,
    orbitAng: 2.35,
    destXYZ: toUnitXYZ(resolveCoords(targetTimezone, exitCountryCode)),
    originXYZ: toUnitXYZ({ lat: 31.23, lon: 121.47 }),
  });

  useEffect(() => {
    const s = stateRef.current;
    s.active = active;
    s.motion = motion;
    s.destXYZ = toUnitXYZ(resolveCoords(targetTimezone, exitCountryCode));
    try {
      const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
      if (localZone && TIMEZONE_COORDS[localZone]) {
        s.originXYZ = toUnitXYZ(TIMEZONE_COORDS[localZone]);
      }
    } catch {
      // 保留默认坐标
    }
    scheduleFrameRef.current?.();
  }, [active, motion, targetTimezone, exitCountryCode]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const W = 216;
    const H = 152;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = W * dpr;
    canvas.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const R = 52;
    const cx = W / 2;
    const cy = H / 2 - 2;
    let rafId = 0;
    let inViewport = true;
    let lastDrawTime = 0;

    // 预创建并复用静态渐变，避免每帧重复分配 GPU/Skia 渐变对象。
    const shadowGrad = ctx.createRadialGradient(cx, cy + R + 7, 3, cx, cy + R + 7, 42);
    shadowGrad.addColorStop(0, 'rgba(65,55,42,0.13)');
    shadowGrad.addColorStop(1, 'rgba(65,55,42,0)');

    const sphereGradOn = ctx.createRadialGradient(cx - 14, cy - 16, 6, cx, cy, R);
    sphereGradOn.addColorStop(0, 'rgba(255,254,250,0.92)');
    sphereGradOn.addColorStop(1, 'rgba(226,232,224,0.82)');

    const sphereGradOff = ctx.createRadialGradient(cx - 14, cy - 16, 6, cx, cy, R);
    sphereGradOff.addColorStop(0, 'rgba(255,254,250,0.92)');
    sphereGradOff.addColorStop(1, 'rgba(232,223,216,0.86)');

    const glassGrad = ctx.createRadialGradient(cx - 18, cy - 20, 4, cx, cy, R);
    glassGrad.addColorStop(0, 'rgba(255,255,255,0.34)');
    glassGrad.addColorStop(0.55, 'rgba(255,254,250,0.06)');
    glassGrad.addColorStop(1, 'rgba(66,100,81,0.12)');

    const arcGrad = ctx.createLinearGradient(cx - 40, cy + 20, cx + 40, cy - 30);
    arcGrad.addColorStop(0, '#9b5b45');
    arcGrad.addColorStop(1, '#426451');

    // 按透明度分桶批量绘制球面点阵，将每帧 240 次独立 fill 降为少量路径提交。
    const ALPHA_BUCKETS = 5;
    const bucketColorsOn = Array.from({ length: ALPHA_BUCKETS }, (_, i) =>
      `rgba(66, 100, 81, ${(0.12 + (i / (ALPHA_BUCKETS - 1)) * 0.78).toFixed(2)})`
    );
    const bucketColorsOff = Array.from({ length: ALPHA_BUCKETS }, (_, i) =>
      `rgba(145, 110, 96, ${(0.12 + (i / (ALPHA_BUCKETS - 1)) * 0.78).toFixed(2)})`
    );
    const backBuckets: Array<Array<{ x: number; y: number; r: number }>> = Array.from(
      { length: ALPHA_BUCKETS },
      () => []
    );
    const frontBuckets: Array<Array<{ x: number; y: number; r: number }>> = Array.from(
      { length: ALPHA_BUCKETS },
      () => []
    );

    const flushDotBuckets = (
      buckets: Array<Array<{ x: number; y: number; r: number }>>,
      palette: string[]
    ) => {
      for (let b = 0; b < buckets.length; b++) {
        const list = buckets[b];
        if (list.length === 0) continue;
        ctx.beginPath();
        for (let i = 0; i < list.length; i++) {
          const d = list[i];
          ctx.moveTo(d.x + d.r, d.y);
          ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
        }
        ctx.fillStyle = palette[b];
        ctx.fill();
        list.length = 0;
      }
    };

    const rotYFn = (p: { x: number; y: number; z: number }, a: number) => {
      const c = Math.cos(a);
      const s = Math.sin(a);
      return { x: p.x * c + p.z * s, y: p.y, z: -p.x * s + p.z * c };
    };
    const rotXFn = (p: { x: number; y: number; z: number }, a: number) => {
      const c = Math.cos(a);
      const s = Math.sin(a);
      return { x: p.x, y: p.y * c - p.z * s, z: p.y * s + p.z * c };
    };

    const computeOrbitPoint = (ang: number, radius: number, tiltX: number, tiltZ: number) => {
      let p = { x: Math.cos(ang), y: 0, z: Math.sin(ang) };
      p = rotXFn(p, tiltX);
      const cz = Math.cos(tiltZ);
      const sz = Math.sin(tiltZ);
      const rx = p.x * cz - p.y * sz;
      const ry = p.x * sz + p.y * cz;
      return { sx: cx + rx * radius, sy: cy - ry * radius, z: p.z };
    };

    const drawOrbitRing = (
      radius: number,
      tiltX: number,
      tiltZ: number,
      backHalf: boolean,
      color: string,
      lineWidth: number,
      dashed: number[] | null
    ) => {
      const steps = 40;
      const startAng = backHalf ? Math.PI : 0;
      const endAng = backHalf ? Math.PI * 2 : Math.PI;
      ctx.save();
      ctx.beginPath();
      for (let i = 0; i <= steps; i++) {
        const ang = startAng + (i / steps) * (endAng - startAng);
        const pt = computeOrbitPoint(ang, radius, tiltX, tiltZ);
        if (i === 0) ctx.moveTo(pt.sx, pt.sy);
        else ctx.lineTo(pt.sx, pt.sy);
      }
      ctx.strokeStyle = color;
      ctx.lineWidth = lineWidth;
      ctx.lineCap = 'butt';
      if (dashed) ctx.setLineDash(dashed);
      ctx.stroke();
      ctx.restore();
    };

    const scheduleFrame = () => {
      if (rafId === 0 && inViewport && !isAppWindowHidden()) {
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    const renderFrame = (now: number) => {
      rafId = 0;
      if (!inViewport || isAppWindowHidden()) return;
      const s = stateRef.current;
      // 空闲自转按 ~30fps 节流，拖拽或波纹反馈时保持 60fps 流畅度。
      const interactive = s.dragging || s.burst > 0 || Math.abs(s.velY) > 0.002 || Math.abs(s.velX) > 0.002;
      const minInterval = interactive ? 14 : 32;
      if (lastDrawTime > 0 && now - lastDrawTime < minInterval) {
        scheduleFrame();
        return;
      }
      const dtScale = lastDrawTime > 0 ? Math.min(3, Math.max(0.5, (now - lastDrawTime) / 16.67)) : 1;
      lastDrawTime = now;

      if (s.motion) {
        s.phase += 0.016 * dtScale;
        s.orbitAng = (s.orbitAng + 0.0135 * dtScale) % (Math.PI * 2);
      }

      if (!s.dragging) {
        if (s.motion) {
          s.rotY += (s.velY + (s.active ? 0.005 : 0.0012)) * dtScale;
          s.tiltX += s.velX * dtScale;
          const dampY = Math.pow(0.93, dtScale);
          const dampX = Math.pow(0.9, dtScale);
          s.velY *= dampY;
          s.velX *= dampX;
          // 轻微回弹至舒适倾角，悬停时向鼠标微倾
          const targetTilt = 0.26 + (s.hovering ? s.hoverY * 0.18 : 0);
          if (Math.abs(s.velX) < 0.002) {
            s.tiltX += (targetTilt - s.tiltX) * Math.min(1, 0.04 * dtScale);
          }
        } else {
          s.velY = 0;
          s.velX = 0;
        }
      }
      s.tiltX = Math.max(-0.85, Math.min(0.85, s.tiltX));
      s.mix += ((s.active ? 1 : 0) - s.mix) * (s.motion ? Math.min(1, 0.08 * dtScale) : 1);
      if (s.burst > 0) s.burst = s.motion ? Math.max(0, s.burst - 0.025 * dtScale) : 0;

      const mix = s.mix;
      const emix = easeInOutCubic(mix);
      const effectiveRotY = s.rotY + (s.hovering && !s.dragging ? s.hoverX * 0.16 : 0);
      const project = (p: { x: number; y: number; z: number }, scale = R) => {
        const q = rotXFn(rotYFn(p, effectiveRotY), s.tiltX);
        return { sx: cx + q.x * scale, sy: cy - q.y * scale, z: q.z };
      };

      const orbitTiltX = 0.34 + s.tiltX * 0.3;
      const orbitTiltZ = -0.16;

      // 方向 B：关闭态沿外侧 3D 虚线轨道公转（带前后遮挡），开启态收束至球心护罩内
      const insideX = cx + Math.sin(effectiveRotY) * 3.5;
      const insideY = cy + (s.motion ? Math.sin(s.phase * 2.1) * 2.2 : 0) - s.tiltX * 5;
      const orbitPt = computeOrbitPoint(s.orbitAng, R * 1.3, orbitTiltX, orbitTiltZ);
      const crabX = lerp(orbitPt.sx, insideX, emix);
      const crabY = lerp(orbitPt.sy, insideY, emix);
      const depthScale = 0.78 + ((orbitPt.z + 1) / 2) * 0.3;
      const crabScale = lerp(depthScale, 1.06, emix);
      const crabLayer: 'back' | 'inside' | 'front' = emix > 0.52
        ? 'inside'
        : orbitPt.z < 0
          ? 'back'
          : 'front';
      const crabOpts: CrabDrawOptions = {
        alpha: lerp(0.72 + ((orbitPt.z + 1) / 2) * 0.28, 1, emix),
        blink: s.motion && (s.phase % 4.2) > 4.06,
        armsUp: emix,
        walkPhase: s.motion ? s.phase * 4 : 0,
      };

      ctx.clearRect(0, 0, W, H);

      // 1. 底部立体投影（复用预创建渐变）
      ctx.fillStyle = shadowGrad;
      ctx.beginPath();
      ctx.ellipse(cx, cy + R + 7, 42, 7.5, 0, 0, Math.PI * 2);
      ctx.fill();

      // 2. 背面 3D 赤道轨道环
      const ringBack = mix > 0.5
        ? `rgba(66,100,81,${(0.2 * mix).toFixed(2)})`
        : `rgba(155,91,69,${(0.32 * (1 - mix)).toFixed(2)})`;
      drawOrbitRing(R * 1.24, orbitTiltX, orbitTiltZ, true, ringBack, 1.15, mix > 0.5 ? null : [4, 4]);

      // 2.5 关闭态小螃蟹绕行至球体背面时，先绘制在球体之后
      if (crabLayer === 'back') {
        drawClaudeCrab(ctx, crabX, crabY, crabScale, crabOpts);
      }

      // 3. 半透明纸面球体底（复用预创建渐变）
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.fillStyle = mix > 0.5 ? sphereGradOn : sphereGradOff;
      ctx.fill();

      // 4. 背面半球点阵（z < 0，位于球内小螃蟹后方；按透明度分桶批量绘制）
      const dotPalette = mix > 0.5 ? bucketColorsOn : bucketColorsOff;
      for (const p of SPHERE_POINTS) {
        const pr = project(p);
        if (pr.z >= 0) continue;
        const depth = (pr.z + 1) / 2;
        const alpha = 0.08 + depth * 0.22;
        const size = 0.72 + depth * 0.7;
        const bucket = Math.min(ALPHA_BUCKETS - 1, Math.max(0, Math.floor(((alpha - 0.08) / 0.87) * ALPHA_BUCKETS)));
        backBuckets[bucket].push({ x: pr.sx, y: pr.sy, r: size });
      }
      flushDotBuckets(backBuckets, dotPalette);

      // 5. 开启态：小螃蟹收束至防护球内部核心 + 柔和保护罩玻璃反光
      if (crabLayer === 'inside') {
        const glassMix = Math.min(1, Math.max(0, (emix - 0.52) / 0.48));
        ctx.save();
        ctx.beginPath();
        ctx.arc(cx, cy, R - 2, 0, Math.PI * 2);
        ctx.clip();

        if (glassMix > 0.01) {
          ctx.fillStyle = `rgba(66,100,81,${(0.1 * glassMix).toFixed(2)})`;
          ctx.beginPath();
          ctx.arc(crabX, crabY, 22, 0, Math.PI * 2);
          ctx.fill();
        }

        drawClaudeCrab(ctx, crabX, crabY, crabScale, crabOpts);

        if (glassMix > 0.01) {
          ctx.globalAlpha = glassMix;
          ctx.fillStyle = glassGrad;
          ctx.fillRect(cx - R, cy - R, R * 2, R * 2);
        }
        ctx.restore();
      }

      // 6. 正面半球点阵（z >= 0，从球内小螃蟹身前掠过，建立真实“在内部”的景深；分桶批量绘制）
      const pointerPx = cx + s.hoverX * R;
      const pointerPy = cy + s.hoverY * R;
      for (const p of SPHERE_POINTS) {
        const pr = project(p);
        if (pr.z < 0) continue;
        const depth = (pr.z + 1) / 2;
        let boost = 0;
        if (s.hovering) {
          const dist = Math.hypot(pr.sx - pointerPx, pr.sy - pointerPy);
          if (dist < 28) boost = (1 - dist / 28) * 0.45;
        }
        const alpha = Math.min(0.95, 0.14 + depth * (0.46 * mix + 0.32 * (1 - mix)) + boost);
        const size = 0.8 + depth * 1.05 + boost * 0.75;
        const bucket = Math.min(ALPHA_BUCKETS - 1, Math.max(0, Math.floor(((alpha - 0.08) / 0.87) * ALPHA_BUCKETS)));
        frontBuckets[bucket].push({ x: pr.sx, y: pr.sy, r: size });
      }
      flushDotBuckets(frontBuckets, dotPalette);

      // 7. 球体轮廓与左上角高光弧
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.strokeStyle = mix > 0.5 ? 'rgba(66,100,81,0.36)' : 'rgba(155,91,69,0.36)';
      ctx.lineWidth = s.hovering ? 1.45 : 1.15;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx, cy, R - 4, -Math.PI * 0.78, -Math.PI * 0.48);
      ctx.strokeStyle = 'rgba(255,255,255,0.55)';
      ctx.lineWidth = 2;
      ctx.lineCap = 'round';
      ctx.stroke();
      ctx.restore();

      // 8. 开启态：3D 抛物线大圆光弧
      if (mix > 0.04) {
        const steps = 36;
        const drawSteps = Math.max(2, Math.floor(steps * mix));
        ctx.save();
        ctx.beginPath();
        for (let i = 0; i <= drawSteps; i++) {
          const u = i / steps;
          const lx = s.originXYZ.x * (1 - u) + s.destXYZ.x * u;
          const ly = s.originXYZ.y * (1 - u) + s.destXYZ.y * u;
          const lz = s.originXYZ.z * (1 - u) + s.destXYZ.z * u;
          const len = Math.hypot(lx, ly, lz) || 1;
          const lift = 1 + Math.sin(u * Math.PI) * 0.34;
          const pr = project({ x: (lx / len) * lift, y: (ly / len) * lift, z: (lz / len) * lift });
          if (i === 0) ctx.moveTo(pr.sx, pr.sy);
          else ctx.lineTo(pr.sx, pr.sy);
        }
        ctx.strokeStyle = arcGrad;
        ctx.lineWidth = 2.15;
        ctx.lineCap = 'round';
        ctx.stroke();
        ctx.restore();

        if (s.motion) {
          const u = (s.phase * 0.42) % 1;
          if (u < mix) {
            const lx = s.originXYZ.x * (1 - u) + s.destXYZ.x * u;
            const ly = s.originXYZ.y * (1 - u) + s.destXYZ.y * u;
            const lz = s.originXYZ.z * (1 - u) + s.destXYZ.z * u;
            const len = Math.hypot(lx, ly, lz) || 1;
            const lift = 1 + Math.sin(u * Math.PI) * 0.34;
            const pr = project({ x: (lx / len) * lift, y: (ly / len) * lift, z: (lz / len) * lift });
            ctx.beginPath();
            ctx.arc(pr.sx, pr.sy, 3.2, 0, Math.PI * 2);
            ctx.fillStyle = '#fffefa';
            ctx.fill();
            ctx.strokeStyle = '#426451';
            ctx.lineWidth = 1.45;
            ctx.stroke();
          }
        }
      }

      // 9. 前面 3D 赤道轨道环
      const ringFront = mix > 0.5
        ? `rgba(66,100,81,${(0.36 * mix).toFixed(2)})`
        : `rgba(155,91,69,${(0.72 * (1 - mix)).toFixed(2)})`;
      drawOrbitRing(R * 1.24, orbitTiltX, orbitTiltZ, false, ringFront, mix > 0.5 ? 1.15 : 1.6, mix > 0.5 ? null : [5, 4]);

      // 10. 关闭态：球心柔和防误连虚线阻断环
      if (mix < 0.85) {
        const lockA = (1 - mix) * 0.65;
        const pulse = s.motion ? 0.92 + Math.sin(s.phase * 2.2) * 0.08 : 1;
        ctx.save();
        ctx.globalAlpha = lockA;
        ctx.beginPath();
        ctx.arc(cx, cy, 16 * pulse + s.burst * 8, 0, Math.PI * 2);
        ctx.strokeStyle = 'rgba(155,91,69,0.55)';
        ctx.setLineDash([3, 3]);
        ctx.lineWidth = 1.25;
        ctx.stroke();
        ctx.restore();
      }

      // 11. 目标落点定位涟漪 + 点击脉冲波纹
      const dPr = project(s.destXYZ);
      if (mix > 0.5 && dPr.z > -0.25) {
        if (s.motion) {
          const rip = (s.phase * 0.7) % 1;
          ctx.beginPath();
          ctx.arc(dPr.sx, dPr.sy, 4 + rip * 12, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(66,100,81,${((1 - rip) * 0.65 * mix).toFixed(2)})`;
          ctx.lineWidth = 1.2;
          ctx.stroke();
        }
        if (s.burst > 0) {
          const br = 5 + (1 - s.burst) * 22;
          ctx.beginPath();
          ctx.arc(dPr.sx, dPr.sy, br, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(66,100,81,${(s.burst * 0.85).toFixed(2)})`;
          ctx.lineWidth = 1.5;
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(dPr.sx, dPr.sy, 3.6, 0, Math.PI * 2);
        ctx.fillStyle = '#426451';
        ctx.fill();
        ctx.strokeStyle = '#fffefa';
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }

      // 12. 关闭态小螃蟹绕行至球体前方时，绘制在最前层
      if (crabLayer === 'front') {
        drawClaudeCrab(ctx, crabX, crabY, crabScale, crabOpts);
      }

      if (
        s.motion ||
        s.dragging ||
        (s.motion && (Math.abs(s.velY) > 0.0005 || Math.abs(s.velX) > 0.0005 || s.burst > 0))
      ) {
        scheduleFrame();
      }
    };

    let observer: IntersectionObserver | null = null;
    if (typeof IntersectionObserver !== 'undefined') {
      observer = new IntersectionObserver((entries) => {
        const visible = entries.some((entry) => entry.isIntersecting);
        inViewport = visible;
        if (visible) {
          lastDrawTime = 0;
          scheduleFrame();
        } else if (rafId !== 0) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
      });
      observer.observe(canvas);
    }

    const unsubVisibility = subscribeAppVisibility(() => {
      if (isAppWindowHidden()) {
        if (rafId !== 0) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
      } else {
        lastDrawTime = 0;
        scheduleFrame();
      }
    });

    scheduleFrameRef.current = scheduleFrame;
    scheduleFrame();
    return () => {
      scheduleFrameRef.current = null;
      observer?.disconnect();
      unsubVisibility();
      if (rafId !== 0) window.cancelAnimationFrame(rafId);
    };
  }, []);

  const handlePointerDown = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    const s = stateRef.current;
    s.dragging = true;
    s.dragMoved = false;
    s.lastX = event.clientX;
    s.lastY = event.clientY;
    s.velY = 0;
    s.velX = 0;
    setDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
    scheduleFrameRef.current?.();
  };

  const handlePointerMove = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    const s = stateRef.current;
    const rect = event.currentTarget.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      s.hoverX = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      s.hoverY = ((event.clientY - rect.top) / rect.height) * 2 - 1;
      s.hovering = true;
    }
    if (!s.dragging) {
      scheduleFrameRef.current?.();
      return;
    }
    const dx = event.clientX - s.lastX;
    const dy = event.clientY - s.lastY;
    if (Math.abs(dx) > 2 || Math.abs(dy) > 2) s.dragMoved = true;
    s.lastX = event.clientX;
    s.lastY = event.clientY;
    s.rotY += dx * 0.012;
    s.tiltX = Math.max(-0.85, Math.min(0.85, s.tiltX + dy * 0.01));
    if (s.motion) {
      s.velY = dx * 0.008;
      s.velX = dy * 0.005;
    }
    scheduleFrameRef.current?.();
  };

  const handlePointerUp = (event: ReactPointerEvent<HTMLCanvasElement>) => {
    const s = stateRef.current;
    if (!s.dragging) return;
    s.dragging = false;
    setDragging(false);
    try { event.currentTarget.releasePointerCapture(event.pointerId); } catch { /* ignore */ }
    if (!s.dragMoved && s.motion) {
      s.burst = 1;
    }
    scheduleFrameRef.current?.();
  };

  const handlePointerLeave = () => {
    const s = stateRef.current;
    s.hovering = false;
    s.hoverX = 0;
    s.hoverY = 0;
    scheduleFrameRef.current?.();
  };

  const handleDoubleClick = () => {
    const s = stateRef.current;
    s.rotY = 0.55;
    s.tiltX = 0.26;
    s.velY = 0;
    s.velX = 0;
    if (s.motion) s.burst = 1;
    scheduleFrameRef.current?.();
  };

  const cityShort = exitCity || exitLabel || (targetTimezone ? targetTimezone.split('/').pop()?.replaceAll('_', ' ') : null);
  const clockSub = active
    ? (!targetTimezone
      ? text('缺少目标出口时区', 'Target exit timezone unavailable')
      : timezoneMismatch
        ? text('系统时区待对齐', 'System timezone mismatch')
        : cityShort
          ? text(`${cityShort} · 已与出口同步`, `${cityShort} · synced to exit`)
          : text('已与目标地区同步', 'Synced to target region'))
    : text('保持本机原始时区', 'Keeping local timezone');

  const tone = !connected || hasError || timezoneMismatch || circuitBreakActive ? 'danger' : active ? 'ok' : 'muted';
  const showWarning = !connected || hasError || timezoneMismatch || circuitBreakActive;
  const warningLabel = !connected
    ? text('本机服务未连接', 'Local service disconnected')
    : circuitBreakActive
      ? text('出口硬熔断已触发，点击查看出口设置', 'Exit circuit breaker tripped; select to review')
      : timezoneMismatch
        ? text('系统时区与目标出口不一致', 'System timezone does not match target exit')
        : text('存在运行异常，点击查看详情', 'Runtime issue detected; select to review');

  return (
    <div
      className="workspace-flow workspace-flow--guard workspace-flow--globe"
      data-tone={tone}
      data-active={active}
      data-transition={transitioning}
      data-motion={motion}
      role="group"
      aria-label={
        active
          ? timezoneMismatch
            ? text('环境防护 3D 经纬球：防护运行中，Claude 图标位于防护球内部，系统时区待对齐，支持鼠标拖拽旋转', 'Environment protection 3D globe: active, Claude icon protected inside the globe, system timezone mismatch; drag to rotate')
            : text('环境防护 3D 经纬球：防护运行中，Claude 图标位于防护球内部，已同步目标时区与外部出口，支持鼠标拖拽旋转', 'Environment protection 3D globe: active, Claude icon protected inside the globe, synced to target timezone and exit; drag to rotate')
          : text(`环境防护 3D 经纬球：防护未开启，Claude 图标位于外轨待机，${guardLabel}，支持鼠标拖拽旋转`, `Environment protection 3D globe: inactive, Claude icon orbiting outside, ${guardLabel}; drag to rotate`)
      }
    >
      <div className="gflow-row">
        <div className="gflow-canvas-wrap">
          <canvas
            ref={canvasRef}
            className="gflow-canvas"
            data-dragging={dragging}
            width={216}
            height={152}
            title={text('拖拽旋转 3D 地球 · 单击脉冲定位 · 双击复位', 'Drag to rotate 3D globe · click to ping · double-click to reset')}
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={handlePointerUp}
            onPointerLeave={handlePointerLeave}
            onDoubleClick={handleDoubleClick}
          />
          {showWarning && (
            <button
              type="button"
              className="gflow-warning"
              onClick={timezoneMismatch ? onOpenTests : onOpenProxy}
              aria-label={warningLabel}
              title={warningLabel}
            >
              !
            </button>
          )}
        </div>

        <div className="gflow-readouts">
          <button
            type="button"
            className="gflow-card gflow-card--sage gflow-card--clock"
            title={
              active
                ? text(`目标时区 ${targetTimezone ?? '—'} · 系统时区 ${systemTimezone ?? '—'} · 点击查看检测项`, `Target ${targetTimezone ?? '—'} · System ${systemTimezone ?? '—'} · view tests`)
                : text('开启防护后自动同步目标地区时间与受管环境', 'Enable protection to sync target region clock and environment')
            }
            onClick={onOpenTests}
          >
            <span className="gflow-card__top">
              <span>{active && targetTimezone ? text('目标地区时间', 'Target region time') : text('本机当前时间', 'Local system time')}</span>
              <span className="gflow-offset">{active ? (!targetTimezone ? text('未获取目标时区', 'Target timezone unavailable') : timezoneMismatch ? text('未对齐', 'Mismatch') : (utcOffset || text('已同步', 'Synced'))) : text('未同步', 'Unsynced')}</span>
            </span>
            <strong className="gflow-clock-time">{clockText}</strong>
            <small className="gflow-card__sub">{clockSub}</small>
          </button>

          <button
            type="button"
            className="gflow-card gflow-card--accent"
            title={guardLabel}
            onClick={onOpenCompare}
          >
            <span className="gflow-card__top">
              <span>{text('本地防误连', 'Local guard')}</span>
              <span className="gflow-guard-badge">{guardBadge}</span>
            </span>
            <strong>{guardLabel}</strong>
          </button>
        </div>
      </div>

      <span className="eflow-sr-only">
        {guardAllowed && !guardUnknown ? text('环境防护链路已激活', 'Protection pipeline active') : guardLabel}
      </span>
    </div>
  );
}
