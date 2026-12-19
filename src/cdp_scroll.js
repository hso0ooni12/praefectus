function scrollElement(axis, delta) {
    const style = getComputedStyle(this);
    const rect = this.getBoundingClientRect();
    const visible = style.display !== 'none' && style.visibility === 'visible' &&
        Number(style.opacity) > 0 && rect.width > 0 && rect.height > 0;
    const enabled = !this.matches(':disabled');
    const receives = style.pointerEvents !== 'none';
    const overflow = ['auto', 'scroll', 'overlay'];

    // Flex reversal acts on the main axis, wrap reversal on the cross axis.
    const flex = style.display.endsWith('flex');
    const row = style.flexDirection.startsWith('row');
    const reverse = flex && style.flexDirection.endsWith('reverse');
    const wrap = flex && style.flexWrap === 'wrap-reverse';
    const vertical = style.writingMode !== 'horizontal-tb';
    const backwards = (style.direction === 'rtl') !== (style.writingMode === 'sideways-lr');
    const inlineNegative = backwards !== (row ? reverse : wrap);
    const blockNegative = style.writingMode.endsWith('-rl') !== (row ? wrap : reverse);
    function range(offset, extent, negative, mode) {
        if (!overflow.includes(mode)) return {offset, min: offset, max: offset};
        // CSSOM rounds dimensions to integers but zoom can leave a fractional offset.
        const span = Math.max(0, extent);
        return {offset, min: Math.min(offset, negative ? -span : 0),
            max: Math.max(offset, negative ? 0 : span)};
    }
    const x = range(this.scrollLeft, this.scrollWidth - this.clientWidth,
        vertical ? blockNegative : inlineNegative, style.overflowX);
    const y = range(this.scrollTop, this.scrollHeight - this.clientHeight,
        vertical ? inlineNegative : blockNegative, style.overflowY);
    if (arguments.length === 0) {
        return {connected: this.isConnected, visible, enabled, receives,
            up: y.offset > y.min, down: y.offset < y.max,
            left: x.offset > x.min, right: x.offset < x.max,
            top: y.offset, leftOffset: x.offset};
    }
    const {offset: before, min, max} = axis === 'x' ? x : y;
    const intended = Math.min(max, Math.max(min, before + delta));
    if (!this.isConnected || !visible || !enabled || !receives ||
        !Number.isFinite(intended) || intended === before) return {eligible: false};
    if (axis === 'x') this.scrollLeft = intended;
    else this.scrollTop = intended;
    return {eligible: true, before, intended, after: axis === 'x' ? this.scrollLeft : this.scrollTop};
}
