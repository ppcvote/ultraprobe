/**
 * ultraprobe — Minimal ANSI utility
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

const ESC = '\x1b['
const NO_COLOR = !!process.env.NO_COLOR

export const bold   = (s: string) => NO_COLOR ? s : `${ESC}1m${s}${ESC}0m`
export const red    = (s: string) => NO_COLOR ? s : `${ESC}31m${s}${ESC}0m`
export const green  = (s: string) => NO_COLOR ? s : `${ESC}32m${s}${ESC}0m`
export const yellow = (s: string) => NO_COLOR ? s : `${ESC}33m${s}${ESC}0m`
export const blue   = (s: string) => NO_COLOR ? s : `${ESC}34m${s}${ESC}0m`
export const dim    = (s: string) => NO_COLOR ? s : `${ESC}2m${s}${ESC}0m`
export const cyan   = (s: string) => NO_COLOR ? s : `${ESC}36m${s}${ESC}0m`
