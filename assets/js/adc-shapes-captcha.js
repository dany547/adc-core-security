/**
 * ADC Security: shape puzzle captcha (client). Vanilla JS, no dependencies.
 *
 * Config: window.adcShapesConfig (wp_localize_script).
 * Puzzle coordinates are logical units (lu): the canvas is 360 x 600 lu.
 * The board is the top 240 lu, the tray the bottom 360 lu (3 x 3 cells of 120 lu).
 * Pieces are never rotated or rescaled: each one is drawn at its own angle and size.
 * The server answer is normalised to integers 0..10000 (x/360, y/600).
 */
(function () {
	'use strict';

	var LU_W = 360;
	var LU_H = 600;
	var BOARD_H = 240;
	var CELL_HALF = 60;   // a tray cell is 120 x 120 lu
	var PIECE_HALF = 60;  // a piece is drawn in a 120 x 120 lu square centred on pos
	var MASK_N = 30;      // touch mask: 30 x 30 cells over the 240 x 240 px piece crop
	var MASK_CELL = 4;    // one mask cell = 4 lu
	var SNAP_LU = 44;     // snap radius, lu (matches server SNAP)
	var CONE_COS = 0.5; // cos(60 degrees)
	var TOKEN_RE = /^[A-Za-z0-9]{32}$/;
	var DIRS = {
		ArrowUp: [0, -1],
		ArrowDown: [0, 1],
		ArrowLeft: [-1, 0],
		ArrowRight: [1, 0]
	};

	function num(v, def) {
		var n = Number(v);
		return isFinite(n) ? n : def;
	}

	function clamp(v, lo, hi) {
		return v < lo ? lo : (v > hi ? hi : v);
	}

	function dist(ax, ay, bx, by) {
		var dx = ax - bx, dy = ay - by;
		return Math.sqrt(dx * dx + dy * dy);
	}

	function hasOwn(obj, key) {
		return Object.prototype.hasOwnProperty.call(obj, key);
	}

	// Minimal sprintf: %d, %s, %%, and positional %1$d.
	function fmt(str) {
		var args = Array.prototype.slice.call(arguments, 1);
		var next = 0;
		return String(str).replace(/%(\d+\$)?([ds%])/g, function (m, pos, type) {
			if (type === '%') {
				return '%';
			}
			var v = pos ? args[parseInt(pos, 10) - 1] : args[next++];
			return v === undefined ? '' : String(v);
		});
	}

	/* ---------------------------------------------------------------------
	 * Widget
	 * ------------------------------------------------------------------- */

	function Widget(el, cfg) {
		var canvas = el.querySelector('.adc-shapes__canvas');

		this.el = el;
		this.cfg = cfg || {};
		this.i18n = this.cfg.i18n || {};
		this.limits = this.cfg.limits || {};
		this.ctxName = el.getAttribute('data-ctx') || 'login';

		this.canvas = canvas;
		this.ctx = canvas.getContext('2d');
		this.stage = el.querySelector('.adc-shapes__stage');
		this.labelEl = el.querySelector('.adc-shapes__label');
		this.overlay = el.querySelector('.adc-shapes__overlay');
		this.timerEl = el.querySelector('.adc-shapes__timer');
		this.fillEl = el.querySelector('.adc-shapes__timer-fill');
		this.keysEl = el.querySelector('.adc-shapes__keys');
		this.statusEl = el.querySelector('.adc-shapes__status');
		this.helpEl = el.querySelector('.adc-shapes__help');
		this.actionsEl = el.querySelector('.adc-shapes__actions');
		this.newBtn = el.querySelector('.adc-shapes__new');
		this.fallbackBtn = el.querySelector('.adc-shapes__fallback');
		this.tokenInput = el.querySelector('input[name="adc_shapes_token"]');
		this.answerInput = el.querySelector('input[name="adc_shapes_answer"]');

		this.maskCanvas = document.createElement('canvas');
		this.maskCanvas.width = MASK_N;
		this.maskCanvas.height = MASK_N;
		this.maskCtx = this.maskCanvas.getContext('2d');

		this.teleport = num(this.limits.teleport, 90);
		this.snapR = num(this.limits.snap, SNAP_LU);
		this.tapMove = num(this.limits.tapMove, 6);
		this.hitCss = num(this.limits.hitCss, 22);
		this.maxPoints = num(this.limits.maxPoints, 30);
		this.maxGestures = num(this.limits.maxGestures, 4);
		this.ttl = num(this.cfg.ttl, 40);
		this.idleCycles = Math.max(1, num(this.cfg.idleCycles, 3));
		this.fallbackOn = !!this.cfg.fallback && String(this.cfg.fallback) !== '0';

		this.bitmap = null;
		this.ready = false;
		this.loading = false;
		this.token = '';
		this.pieces = [];
		this.anchors = [];
		this.active = null;
		this.selected = null;
		this.kg = null;
		this.interacted = false;
		this.idleCount = 0;
		this.expired = false;
		this.paused = false;
		this.fallbackMode = false;
		this.expiryHandled = false;
		this.deadline = 0;
		this.t0 = performance.now();
		this.timerId = null;
		this.retryId = null;
		this.raf = null;
		this.seq = 0;
		this.backoff = 0;
		this.lastW = 0;
		this.cssScale = 1;
		this.baseScale = 1;

		if (!this.fallbackOn && this.fallbackBtn) {
			this.fallbackBtn.hidden = true;
		}

		this.bindEvents();
		this.bindForm();
		this.bindResize();
		this.layout();
		this.load('init');
	}

	Widget.prototype.announce = function (text) {
		if (this.statusEl) {
			this.statusEl.textContent = text || '';
		}
	};

	Widget.prototype.rel = function () {
		return Math.max(0, Math.round(performance.now() - this.t0));
	};

	Widget.prototype.touch = function () {
		this.interacted = true;
		this.idleCount = 0;
	};

	Widget.prototype.toLu = function (e) {
		var r = this.canvas.getBoundingClientRect();
		var w = r.width || 1;
		var h = r.height || 1;
		return {
			x: (e.clientX - r.left) * LU_W / w,
			y: (e.clientY - r.top) * LU_H / h
		};
	};

	Widget.prototype.releaseCapture = function (id) {
		try {
			if (this.canvas.hasPointerCapture && this.canvas.hasPointerCapture(id)) {
				this.canvas.releasePointerCapture(id);
			}
		} catch (err) {
			// Capture already gone; nothing to release.
		}
	};

	Widget.prototype.requestRender = function () {
		var self = this;
		if (this.raf) {
			return;
		}
		this.raf = requestAnimationFrame(function () {
			self.raf = null;
			self.render();
		});
	};

	Widget.prototype.isAtCell = function (i) {
		var p = this.pieces[i];
		return Math.abs(p.pos.x - p.cell.x) < 1e-6 && Math.abs(p.pos.y - p.cell.y) < 1e-6;
	};

	Widget.prototype.allPlaced = function () {
		var i;
		if (!this.pieces.length) {
			return false;
		}
		for (i = 0; i < this.pieces.length; i++) {
			if (this.pieces[i].anchor === null) {
				return false;
			}
		}
		return true;
	};

	Widget.prototype.keyIndex = function (node) {
		var v = node && node.getAttribute ? node.getAttribute('data-index') : null;
		var n = v === null ? NaN : parseInt(v, 10);
		return (isNaN(n) || n < 0 || n >= this.pieces.length) ? -1 : n;
	};

	Widget.prototype.keyLabel = function (i) {
		return fmt(this.i18n.piece, i + 1, this.pieces.length) + ', ' +
			(this.pieces[i].anchor !== null ? this.i18n.placed : this.i18n.inTray);
	};

	/* ---------------------------------------------------------------------
	 * Bindings
	 * ------------------------------------------------------------------- */

	Widget.prototype.bindEvents = function () {
		var self = this;
		var c = this.canvas;

		c.addEventListener('pointerdown', function (e) { self.onPointerDown(e); });
		c.addEventListener('pointermove', function (e) { self.onPointerMove(e); });
		c.addEventListener('pointerup', function (e) { self.onPointerUp(e); });
		c.addEventListener('pointercancel', function (e) { self.onPointerCancel(e); });
		c.addEventListener('lostpointercapture', function (e) { self.onPointerCancel(e); });

		// Paused overlay covers the canvas: any trusted tap resumes.
		this.el.addEventListener('pointerdown', function (e) {
			if (e.isTrusted && self.paused) {
				self.resume();
			}
		});
		this.el.addEventListener('keydown', function (e) {
			if (e.isTrusted && self.paused && e.key !== 'Tab') {
				self.resume();
			}
		});

		if (this.keysEl) {
			this.keysEl.addEventListener('keydown', function (e) { self.onKeyDown(e); });
			this.keysEl.addEventListener('focusin', function (e) { self.onKeyFocus(e); });
			this.keysEl.addEventListener('focusout', function () { self.onKeyBlur(); });
		}

		if (this.newBtn) {
			this.newBtn.addEventListener('click', function (e) {
				if (e.isTrusted && !self.loading) {
					self.load('manual');
				}
			});
		}
		if (this.fallbackBtn) {
			this.fallbackBtn.addEventListener('click', function (e) {
				if (e.isTrusted && self.fallbackOn && !self.loading) {
					self.load('manual', 'fallback');
				}
			});
		}

		document.addEventListener('visibilitychange', function () {
			if (document.visibilityState === 'visible') {
				self.tick();
			}
		});
	};

	Widget.prototype.bindForm = function () {
		var self = this;
		var form = this.el.closest ? this.el.closest('form') : null;

		if (!form) {
			return;
		}
		form.addEventListener('submit', function (e) {
			if (self.fallbackMode) {
				return;
			}
			if (self.expired || self.paused || !self.token) {
				e.preventDefault();
				self.announce(self.i18n.expired);
				if (!self.loading) {
					self.load('expire');
				}
				return;
			}
			if (!self.allPlaced()) {
				e.preventDefault();
				self.announce(self.i18n.incomplete);
				return;
			}
			self.serialize();
		});
	};

	Widget.prototype.bindResize = function () {
		var self = this;
		var timer = null;

		var onChange = function () {
			if (timer) {
				clearTimeout(timer);
			}
			timer = setTimeout(function () {
				timer = null;
				if (self.fallbackMode) {
					return;
				}
				var w = self.stage.clientWidth;
				// Only a width change matters: height changes (mobile URL bar, keyboard) are ignored.
				if (Math.abs(w - self.lastW) > 2) {
					self.layout();
					self.load('resize');
				}
			}, 250);
		};

		if (typeof ResizeObserver === 'function') {
			new ResizeObserver(onChange).observe(this.stage);
		} else {
			window.addEventListener('resize', onChange);
			window.addEventListener('orientationchange', onChange);
		}
	};

	/* ---------------------------------------------------------------------
	 * Layout and drawing
	 * ------------------------------------------------------------------- */

	Widget.prototype.layout = function () {
		var cssW = this.stage.clientWidth || 320;
		var cssH = cssW * LU_H / LU_W;
		var dpr = Math.min(3, window.devicePixelRatio || 1);
		var s = cssW / LU_W * dpr;

		this.lastW = cssW;
		this.cssScale = cssW / LU_W;
		this.baseScale = s;

		this.canvas.style.width = cssW + 'px';
		this.canvas.style.height = cssH + 'px';
		this.canvas.width = Math.round(cssW * dpr);
		this.canvas.height = Math.round(cssH * dpr);
		this.ctx.setTransform(s, 0, 0, s, 0, 0);
		this.render();
	};

	Widget.prototype.render = function () {
		var ctx = this.ctx;
		var s = this.baseScale;
		var i, a, h, hp;

		ctx.setTransform(s, 0, 0, s, 0, 0);
		ctx.clearRect(0, 0, LU_W, LU_H);
		if (!this.bitmap) {
			return;
		}

		// Board: PNG region 0,0 720x480 px = 360x240 lu.
		ctx.drawImage(this.bitmap, 0, 0, 720, 480, 0, 0, LU_W, BOARD_H);

		// Tray.
		ctx.fillStyle = '#ECEFF3';
		ctx.fillRect(0, BOARD_H, LU_W, LU_H - BOARD_H);
		ctx.fillStyle = '#C9CFD8';
		ctx.fillRect(0, BOARD_H, LU_W, 1);

		// Anchors: identical for real slots and decoys.
		ctx.strokeStyle = '#7C8796';
		ctx.lineWidth = 2;
		for (i = 0; i < this.anchors.length; i++) {
			a = this.anchors[i];
			ctx.beginPath();
			ctx.arc(a.x, a.y, 7, 0, Math.PI * 2);
			ctx.stroke();
		}

		var order = this.drawOrder();
		for (i = 0; i < order.length; i++) {
			this.drawPiece(order[i]);
		}

		// Halo on the active (dragged) or keyboard-selected piece.
		h = this.active ? this.active.i : this.selected;
		if (h !== null && h >= 0 && h < this.pieces.length) {
			hp = this.pieces[h];
			ctx.strokeStyle = '#FFB000';
			ctx.lineWidth = 3;
			if (this.isAtCell(h)) {
				ctx.strokeRect(hp.cell.x - CELL_HALF, hp.cell.y - CELL_HALF, CELL_HALF * 2, CELL_HALF * 2);
			} else {
				ctx.beginPath();
				ctx.arc(hp.pos.x, hp.pos.y, 10, 0, Math.PI * 2);
				ctx.stroke();
			}
		}
	};

	Widget.prototype.drawOrder = function () {
		var order = [];
		var activeI = this.active ? this.active.i : -1;
		var i;
		for (i = 0; i < this.pieces.length; i++) {
			if (i !== activeI && this.pieces[i].anchor === null) {
				order.push(i);
			}
		}
		for (i = 0; i < this.pieces.length; i++) {
			if (i !== activeI && this.pieces[i].anchor !== null) {
				order.push(i);
			}
		}
		if (activeI >= 0) {
			order.push(activeI);
		}
		return order;
	};

	Widget.prototype.drawPiece = function (i) {
		var p = this.pieces[i];
		var ctx = this.ctx;
		var dragging = !!this.active && this.active.i === i;

		// Same size in the tray, on the board and while dragged; no rotation.
		ctx.save();
		if (dragging) {
			ctx.globalAlpha = 0.85;
		}
		ctx.drawImage(this.bitmap, p.rect[0], p.rect[1], p.rect[2], p.rect[3],
			p.pos.x - PIECE_HALF, p.pos.y - PIECE_HALF, PIECE_HALF * 2, PIECE_HALF * 2);
		ctx.restore();
	};

	/* ---------------------------------------------------------------------
	 * Hit testing (touch masks, §8.4)
	 * ------------------------------------------------------------------- */

	Widget.prototype.buildMask = function (rect) {
		var N = MASK_N;
		var ctx = this.maskCtx;
		var base = new Uint8Array(N * N);
		var out = new Uint8Array(N * N);
		var px, k, x, y, dx, dy, nx, ny;

		ctx.clearRect(0, 0, N, N);
		ctx.drawImage(this.bitmap, rect[0], rect[1], rect[2], rect[3], 0, 0, N, N);
		px = ctx.getImageData(0, 0, N, N).data;
		for (k = 0; k < N * N; k++) {
			base[k] = px[k * 4 + 3] > 100 ? 1 : 0;
		}

		var r = Math.max(3, Math.ceil((this.hitCss / this.cssScale) / MASK_CELL));
		var r2 = r * r;
		for (y = 0; y < N; y++) {
			for (x = 0; x < N; x++) {
				if (!base[y * N + x]) {
					continue;
				}
				for (dy = -r; dy <= r; dy++) {
					for (dx = -r; dx <= r; dx++) {
						if (dx * dx + dy * dy > r2) {
							continue;
						}
						nx = x + dx;
						ny = y + dy;
						if (nx >= 0 && ny >= 0 && nx < N && ny < N) {
							out[ny * N + nx] = 1;
						}
					}
				}
			}
		}
		return out;
	};

	Widget.prototype.safeMask = function (rect) {
		try {
			return this.buildMask(rect);
		} catch (err) {
			return null; // Falls back to a radius test in maskHit.
		}
	};

	Widget.prototype.maskHit = function (i, x, y) {
		var p = this.pieces[i];
		var dx, dy, mx, my;

		if (!p.mask) {
			return dist(x, y, p.pos.x, p.pos.y) <= 20;
		}
		// Pieces are never rotated, so the mask is only offset by the piece centre.
		dx = x - p.pos.x;
		dy = y - p.pos.y;
		mx = Math.floor((dx + PIECE_HALF) / MASK_CELL);
		my = Math.floor((dy + PIECE_HALF) / MASK_CELL);
		if (mx < 0 || my < 0 || mx >= MASK_N || my >= MASK_N) {
			return false;
		}
		return p.mask[my * MASK_N + mx] === 1;
	};

	Widget.prototype.hitTest = function (x, y) {
		var n = this.pieces.length;
		var list = [];
		var i, idx, p;

		if (this.selected !== null && this.selected < n) {
			list.push(this.selected);
		}
		for (i = n - 1; i >= 0; i--) {
			if (i !== this.selected && this.pieces[i].anchor !== null) {
				list.push(i);
			}
		}
		for (i = n - 1; i >= 0; i--) {
			if (i !== this.selected && this.pieces[i].anchor === null) {
				list.push(i);
			}
		}

		for (i = 0; i < list.length; i++) {
			idx = list[i];
			p = this.pieces[idx];
			if (this.isAtCell(idx)) {
				if (Math.abs(x - p.cell.x) <= CELL_HALF && Math.abs(y - p.cell.y) <= CELL_HALF) {
					return idx;
				}
			} else if (this.maskHit(idx, x, y)) {
				return idx;
			}
		}
		return -1;
	};

	/* ---------------------------------------------------------------------
	 * Pointer input (§8.7)
	 * ------------------------------------------------------------------- */

	Widget.prototype.onPointerDown = function (e) {
		var p, i, piece, from;

		if (!e.isTrusted || this.active) {
			return;
		}
		if (e.pointerType === 'mouse' && e.button !== 0) {
			return;
		}
		if (this.expired || this.paused) {
			this.resume();
			return;
		}
		if (!this.ready) {
			return;
		}

		p = this.toLu(e);
		i = this.hitTest(p.x, p.y);
		if (i < 0) {
			return;
		}
		piece = this.pieces[i];

		try {
			this.canvas.setPointerCapture(e.pointerId);
		} catch (err) {
			// Without capture, moves outside the canvas are simply lost.
		}

		if (this.kg && this.kg.i === i) {
			this.kg = null;
		}
		from = {
			anchor: piece.anchor,
			mode: piece.mode,
			atCell: this.isAtCell(i),
			pos: { x: piece.pos.x, y: piece.pos.y }
		};
		if (piece.anchor !== null) {
			if (this.anchors[piece.anchor].occupied === i) {
				this.anchors[piece.anchor].occupied = null;
			}
			piece.anchor = null;
		}

		this.active = {
			i: i,
			pointerId: e.pointerId,
			offset: { x: piece.pos.x - p.x, y: piece.pos.y - p.y },
			from: from,
			gesture: [[piece.pos.x, piece.pos.y, this.rel()]],
			startPos: { x: piece.pos.x, y: piece.pos.y },
			last: { x: piece.pos.x, y: piece.pos.y },
			tap: true
		};
		this.touch();
		this.render();
	};

	Widget.prototype.onPointerMove = function (e) {
		var a = this.active;
		var list, piece, k, p, c, now;

		if (!e.isTrusted || !a || e.pointerId !== a.pointerId) {
			return;
		}
		list = (e.getCoalescedEvents && e.getCoalescedEvents()) || [];
		if (!list.length) {
			list = [e];
		}
		piece = this.pieces[a.i];

		for (k = 0; k < list.length; k++) {
			p = this.toLu(list[k]);
			c = { x: p.x + a.offset.x, y: p.y + a.offset.y };
			// Teleport: a jump larger than the limit between two samples aborts the drag.
			if (dist(c.x, c.y, a.last.x, a.last.y) > this.teleport) {
				this.abortDrag();
				return;
			}
			c.x = clamp(c.x, 0, LU_W);
			c.y = clamp(c.y, 0, LU_H);
			piece.pos = { x: c.x, y: c.y };
			a.last = { x: c.x, y: c.y };
			now = this.rel();
			a.gesture.push([c.x, c.y, now]);
			if (a.tap && dist(c.x, c.y, a.startPos.x, a.startPos.y) > this.tapMove) {
				a.tap = false;
			}
		}
		this.requestRender();
	};

	Widget.prototype.onPointerUp = function (e) {
		var a = this.active;
		var piece, j, an;

		if (!e.isTrusted || !a || e.pointerId !== a.pointerId) {
			return;
		}
		this.active = null;
		this.releaseCapture(a.pointerId);
		piece = this.pieces[a.i];

		if (a.tap) {
			// Tap (no real movement): the piece goes back to where it was.
			this.restoreFrom(a.i, a.from);
		} else if (a.from.mode === 'k' || (a.from.anchor === null && !a.from.atCell)) {
			// Pointer chains must start in the tray cell; return a keyboard-placed piece there instead of appending to a keyboard chain.
			this.returnToTray(a.i);
			this.announce(this.i18n.returned || this.i18n.lost);
		} else {
			a.gesture.push([piece.pos.x, piece.pos.y, this.rel()]);
			j = this.snap(a.i);
			if (j >= 0) {
				an = this.anchors[j];
				piece.pos = { x: an.x, y: an.y };
				piece.anchor = j;
				an.occupied = a.i;
				piece.mode = 'p';
				if (a.from.anchor === null) {
					piece.chain = [this.down(a.gesture)];
				} else {
					piece.chain.push(this.down(a.gesture));
				}
				if (piece.chain.length > this.maxGestures) {
					this.returnToTray(a.i);
					this.announce(this.i18n.tooMany);
				}
			} else {
				this.returnToTray(a.i);
			}
		}
		this.commit();
	};

	Widget.prototype.onPointerCancel = function (e) {
		var a = this.active;

		if (!a || (e && e.pointerId !== undefined && e.pointerId !== a.pointerId)) {
			return;
		}
		this.active = null;
		this.restoreFrom(a.i, a.from);
		this.commit();
	};

	Widget.prototype.abortDrag = function () {
		var a = this.active;

		this.active = null;
		this.releaseCapture(a.pointerId);
		this.restoreFrom(a.i, a.from);
		this.announce(this.i18n.lost);
		this.commit();
	};

	/* ---------------------------------------------------------------------
	 * Piece state
	 * ------------------------------------------------------------------- */

	Widget.prototype.snap = function (i) {
		var p = this.pieces[i];
		var best = -1;
		var bestD = Infinity;
		var j, an, d;

		for (j = 0; j < this.anchors.length; j++) {
			an = this.anchors[j];
			if (an.occupied !== null) {
				continue;
			}
			d = dist(p.pos.x, p.pos.y, an.x, an.y);
			if (d <= this.snapR && d < bestD) {
				best = j;
				bestD = d;
			}
		}
		return best;
	};

	Widget.prototype.down = function (g) {
		var L = g.length;
		var M = this.maxPoints;
		var pts = g;
		var out, k;

		if (L > M) {
			out = [g[0]];
			for (k = 1; k <= M - 2; k++) {
				out.push(g[Math.round(k * (L - 1) / (M - 1))]);
			}
			out.push(g[L - 1]);
			pts = out;
		}
		return pts.map(function (q) {
			return [
				clamp(Math.round(q[0] / LU_W * 10000), 0, 10000),
				clamp(Math.round(q[1] / LU_H * 10000), 0, 10000),
				Math.max(0, Math.round(q[2]))
			];
		});
	};

	Widget.prototype.restoreFrom = function (i, from) {
		var p = this.pieces[i];
		var an;

		if (from.anchor !== null && this.anchors[from.anchor].occupied === null) {
			an = this.anchors[from.anchor];
			p.anchor = from.anchor;
			an.occupied = i;
			p.pos = { x: an.x, y: an.y };
		} else if (from.anchor !== null) {
			this.returnToTray(i);
		} else {
			p.anchor = null;
			p.pos = { x: p.cell.x, y: p.cell.y };
		}
	};

	Widget.prototype.returnToTray = function (i) {
		var p = this.pieces[i];

		if (p.anchor !== null && this.anchors[p.anchor].occupied === i) {
			this.anchors[p.anchor].occupied = null;
		}
		p.anchor = null;
		p.pos = { x: p.cell.x, y: p.cell.y };
		p.chain = [];
		p.mode = null;
	};

	Widget.prototype.serialize = function () {
		var out = [];
		var i, p, payload;

		for (i = 0; i < this.pieces.length; i++) {
			p = this.pieces[i];
			if (p.anchor === null) {
				continue;
			}
			out.push({ i: i, a: p.anchor, r: 0, m: p.mode || 'p', g: p.chain });
		}
		payload = JSON.stringify({ v: 1, p: out });
		if (this.answerInput) {
			this.answerInput.value = payload;
		}
		return payload;
	};

	// Shared tail of every state change: save answer, refresh UI, handle expiry.
	Widget.prototype.commit = function () {
		this.serialize();
		this.updateKeys();
		this.render();
		if (this.allPlaced()) {
			this.announce(this.i18n.complete);
		}
		if (this.expired && !this.active) {
			this.handleExpiry();
		}
	};

	/* ---------------------------------------------------------------------
	 * Keyboard (§8.8)
	 * ------------------------------------------------------------------- */

	Widget.prototype.buildKeys = function () {
		var i, b;

		if (!this.keysEl) {
			return;
		}
		while (this.keysEl.firstChild) {
			this.keysEl.removeChild(this.keysEl.firstChild);
		}
		for (i = 0; i < this.pieces.length; i++) {
			b = document.createElement('button');
			b.type = 'button';
			b.className = 'adc-shapes__key screen-reader-text';
			b.setAttribute('data-index', String(i));
			this.keysEl.appendChild(b);
		}
		this.updateKeys();
	};

	Widget.prototype.updateKeys = function () {
		var buttons, i, idx;

		if (!this.keysEl) {
			return;
		}
		buttons = this.keysEl.querySelectorAll('button');
		for (i = 0; i < buttons.length; i++) {
			idx = this.keyIndex(buttons[i]);
			if (idx >= 0) {
				buttons[i].textContent = this.keyLabel(idx);
			}
		}
	};

	Widget.prototype.onKeyFocus = function (e) {
		var idx = this.keyIndex(e.target);

		if (idx < 0 || !this.ready) {
			return;
		}
		this.selected = idx;
		this.el.classList.add('has-key-focus');
		this.announce(this.keyLabel(idx));
		this.render();
	};

	Widget.prototype.onKeyBlur = function () {
		this.selected = null;
		this.el.classList.remove('has-key-focus');
		if (this.ready) {
			this.render();
		}
	};

	Widget.prototype.onKeyDown = function (e) {
		var idx, key;

		if (!e.isTrusted || e.key === 'Tab') {
			return;
		}
		if (this.expired || this.paused) {
			this.resume();
			return;
		}
		idx = this.keyIndex(e.target);
		if (idx < 0 || !this.ready) {
			return;
		}
		key = e.key;

		if (hasOwn(DIRS, key)) {
			e.preventDefault();
			this.keyStep(idx, DIRS[key]);
		} else if (key === 'Enter' || key === ' ' || key === 'Spacebar') {
			e.preventDefault();
			this.keyPlace(idx);
		} else if (key === 'Escape') {
			e.preventDefault();
			this.touch();
			if (this.kg && this.kg.i === idx) {
				this.kg = null;
			}
			this.returnToTray(idx);
			this.commit();
		}
	};

	// Moves the piece to the nearest free spot in the arrow's +-60 degree cone.
	Widget.prototype.keyStep = function (i, dir) {
		var p = this.pieces[i];
		var origin = { x: p.pos.x, y: p.pos.y };
		var best = -1;
		var bestD = Infinity;
		var j, an, dx, dy, d, cos;

		for (j = 0; j < this.anchors.length; j++) {
			an = this.anchors[j];
			if (an.occupied !== null && an.occupied !== i) {
				continue;
			}
			dx = an.x - origin.x;
			dy = an.y - origin.y;
			d = Math.sqrt(dx * dx + dy * dy);
			if (d < 1e-3) {
				continue;
			}
			cos = (dx * dir[0] + dy * dir[1]) / d;
			if (cos < CONE_COS) {
				continue;
			}
			if (d < bestD) {
				best = j;
				bestD = d;
			}
		}
		if (best < 0) {
			this.announce(this.i18n.noSpot);
			return;
		}

		this.touch();
		if (p.anchor !== null) {
			if (this.anchors[p.anchor].occupied === i) {
				this.anchors[p.anchor].occupied = null;
			}
			p.anchor = null;
		}
		if (!this.kg || this.kg.i !== i) {
			this.kg = { i: i, pts: [[origin.x, origin.y, this.rel()]], anchor: null };
		}
		an = this.anchors[best];
		p.pos = { x: an.x, y: an.y };
		this.kg.pts.push([an.x, an.y, this.rel()]);
		this.kg.anchor = best;
		this.announce(this.i18n.onSpot);
		this.commit();
	};

	Widget.prototype.keyPlace = function (i) {
		var g = this.kg;
		var p = this.pieces[i];
		var j, an;

		if (!g || g.i !== i || g.anchor === null || this.anchors[g.anchor].occupied !== null) {
			this.announce(this.i18n.noSpot);
			return;
		}
		j = g.anchor;
		an = this.anchors[j];
		p.anchor = j;
		an.occupied = i;
		p.pos = { x: an.x, y: an.y };
		p.mode = 'k';
		p.chain = [this.down(g.pts)];
		this.kg = null;
		this.touch();
		this.announce(this.i18n.placed);
		this.commit();
	};

	/* ---------------------------------------------------------------------
	 * Timer, refresh, pause (§8.9)
	 * ------------------------------------------------------------------- */

	Widget.prototype.startTimer = function (ttl) {
		var self = this;

		this.deadline = performance.now() + ttl * 1000;
		if (this.timerId) {
			clearInterval(this.timerId);
		}
		this.tick();
		this.timerId = setInterval(function () { self.tick(); }, 250);
	};

	Widget.prototype.tick = function () {
		var remaining, progress;

		if (!this.ready || this.paused) {
			return;
		}
		remaining = (this.deadline - performance.now()) / 1000;
		progress = this.ttl > 0 ? clamp(remaining / this.ttl, 0, 1) : 0;
		if (this.fillEl) {
			this.fillEl.style.setProperty('--adc-shapes-progress', String(progress));
		}
		if (this.timerEl) {
			if (remaining <= 10) {
				this.timerEl.classList.add('is-low');
			} else {
				this.timerEl.classList.remove('is-low');
			}
		}
		if (remaining <= 0) {
			this.expired = true;
			if (!this.active) {
				this.handleExpiry();
			}
		}
	};

	Widget.prototype.handleExpiry = function () {
		if (this.expiryHandled) {
			return;
		}
		this.expiryHandled = true;
		if (this.interacted) {
			this.idleCount = 0;
		} else {
			this.idleCount += 1;
		}
		if (this.idleCount >= this.idleCycles) {
			this.pause();
		} else {
			this.load('expire');
		}
	};

	Widget.prototype.pause = function () {
		this.paused = true;
		this.expired = true;
		this.ready = false;
		if (this.timerId) {
			clearInterval(this.timerId);
			this.timerId = null;
		}
		this.token = '';
		if (this.tokenInput) {
			this.tokenInput.value = '';
		}
		if (this.overlay) {
			this.overlay.textContent = this.i18n.paused;
			this.overlay.hidden = false;
		}
		this.announce(this.i18n.paused);
	};

	Widget.prototype.resume = function () {
		if (this.loading || (!this.paused && !this.expired)) {
			return;
		}
		this.idleCount = 0;
		this.load('resume');
	};

	/* ---------------------------------------------------------------------
	 * Loading (§6.2, §7)
	 * ------------------------------------------------------------------- */

	Widget.prototype.load = function (reason, mode) {
		var prev = this.token;

		mode = mode || 'shapes';
		if (this.retryId) {
			clearTimeout(this.retryId);
			this.retryId = null;
		}
		if (this.timerId) {
			clearInterval(this.timerId);
			this.timerId = null;
		}
		if (this.active) {
			this.releaseCapture(this.active.pointerId);
		}
		this.active = null;
		this.kg = null;
		this.selected = null;

		this.seq += 1;
		this.loading = true;
		this.ready = false;
		this.token = '';
		this.interacted = false;
		this.expiryHandled = true; // no expiry while loading; setup() resets it
		if (reason === 'init' || reason === 'manual' || reason === 'resume' || reason === 'resize') {
			this.idleCount = 0;
		}
		if (this.tokenInput) {
			this.tokenInput.value = '';
		}
		if (this.answerInput) {
			this.answerInput.value = '';
		}
		this.announce(this.i18n.loading);
		this.post(reason, mode, prev, this.seq, 0);
	};

	Widget.prototype.post = function (reason, mode, prev, seq, attempt) {
		var self = this;
		var body = new URLSearchParams();

		body.append('action', this.cfg.action || 'adc_shapes_challenge');
		body.append('nonce', String(this.cfg.nonce || ''));
		body.append('ctx', this.ctxName);
		body.append('mode', mode);
		if (prev && TOKEN_RE.test(prev)) {
			body.append('prev', prev);
		}

		fetch(this.cfg.ajaxUrl, { method: 'POST', credentials: 'same-origin', body: body })
			.then(function (res) {
				return res.text();
			})
			.then(function (text) {
				if (seq !== self.seq) {
					return;
				}
				var json = null;
				try {
					json = JSON.parse(text);
				} catch (err) {
					json = null;
				}
				self.onResponse(json, reason, mode, seq);
			}, function () {
				if (seq !== self.seq) {
					return;
				}
				if (attempt < 1) {
					self.retryId = setTimeout(function () {
						self.retryId = null;
						self.post(reason, mode, prev, seq, attempt + 1);
					}, 3000);
					return;
				}
				self.fail(self.i18n.error);
			});
	};

	Widget.prototype.onResponse = function (json, reason, mode, seq) {
		var self = this;
		var data, err, wait;

		if (!json || typeof json !== 'object') {
			this.fail(this.i18n.error);
			return;
		}
		if (json.success) {
			this.backoff = 0;
			data = json.data || {};
			if (data.mode === 'fallback') {
				this.showFallback(data);
			} else {
				this.applyChallenge(data, seq);
			}
			return;
		}

		err = json.data || {};
		if (err.code === 'rate_limited') {
			wait = this.backoff ? Math.min(60, this.backoff * 2) : Math.min(60, Math.max(5, num(err.retry_after, 5)));
			this.backoff = wait;
			this.fail(err.message || this.i18n.error);
			this.retryId = setTimeout(function () {
				self.retryId = null;
				self.load(reason, mode);
			}, wait * 1000);
			return;
		}
		// bad_nonce, fallback_disabled, bad_request, unavailable: no automatic retry.
		this.fail(err.message || this.i18n.error);
	};

	Widget.prototype.fail = function (message) {
		this.loading = false;
		this.announce(message || this.i18n.error);
	};

	Widget.prototype.decode = function (b64) {
		return new Promise(function (resolve, reject) {
			var bin = atob(b64);
			var bytes = new Uint8Array(bin.length);
			var k, blob, img, url;

			for (k = 0; k < bin.length; k++) {
				bytes[k] = bin.charCodeAt(k);
			}
			blob = new Blob([bytes], { type: 'image/png' });

			if (typeof createImageBitmap === 'function') {
				createImageBitmap(blob).then(resolve, reject);
				return;
			}
			img = new Image();
			url = URL.createObjectURL(blob);
			img.onload = function () {
				URL.revokeObjectURL(url);
				resolve(img);
			};
			img.onerror = function () {
				URL.revokeObjectURL(url);
				reject(new Error('decode'));
			};
			img.src = url;
		});
	};

	Widget.prototype.applyChallenge = function (data, seq) {
		var self = this;

		this.t0 = performance.now(); // answer receipt = time 0 for gesture timestamps
		Promise.resolve()
			.then(function () {
				return self.decode(String(data.png || ''));
			})
			.then(function (bitmap) {
				if (seq !== self.seq) {
					return;
				}
				self.bitmap = bitmap;
				self.setup(data);
			})
			.catch(function () {
				if (seq !== self.seq) {
					return;
				}
				self.fail(self.i18n.error);
			});
	};

	Widget.prototype.setup = function (data) {
		var raw = data.pieces || [];
		var list = data.anchors || [];
		var i, p, cell, piece, a;

		this.token = String(data.token || '');
		this.ttl = num(data.ttl, this.ttl);
		this.pieces = [];
		this.anchors = [];
		this.layout(); // sets cssScale before masks are built

		for (i = 0; i < raw.length; i++) {
			p = raw[i];
			cell = {
				x: num(p.cell[0], 0) / 10000 * LU_W,
				y: num(p.cell[1], 0) / 10000 * LU_H
			};
			piece = {
				rect: [num(p.rect[0], 0), num(p.rect[1], 0), num(p.rect[2], 240), num(p.rect[3], 240)],
				cell: cell,
				pos: { x: cell.x, y: cell.y },
				anchor: null,
				chain: [],
				mode: null,
				mask: null
			};
			this.pieces.push(piece);
		}
		for (i = 0; i < list.length; i++) {
			a = list[i];
			this.anchors.push({
				x: num(a[0], 0) / 10000 * LU_W,
				y: num(a[1], 0) / 10000 * LU_H,
				occupied: null
			});
		}
		for (i = 0; i < this.pieces.length; i++) {
			this.pieces[i].mask = this.safeMask(this.pieces[i].rect);
		}

		if (this.tokenInput) {
			this.tokenInput.value = this.token;
		}
		if (this.answerInput) {
			this.answerInput.value = '';
		}
		this.active = null;
		this.selected = null;
		this.kg = null;
		this.interacted = false;
		this.expired = false;
		this.paused = false;
		this.expiryHandled = false;
		this.ready = true;
		this.loading = false;
		if (this.overlay) {
			this.overlay.hidden = true;
		}

		this.buildKeys();
		this.startTimer(this.ttl);
		this.render();
		this.announce(this.i18n.ready);
	};

	// Fallback: replaces the puzzle with the text question (same math fields as the server expects).
	Widget.prototype.showFallback = function (data) {
		var hide = [this.stage, this.timerEl, this.keysEl, this.helpEl, this.actionsEl, this.labelEl];
		var id = 'adc-shapes-math-' + this.ctxName;
		var wrap, label, input, hid, i;

		this.fallbackMode = true;
		this.ready = false;
		this.loading = false;
		this.token = '';
		if (this.timerId) {
			clearInterval(this.timerId);
			this.timerId = null;
		}
		for (i = 0; i < hide.length; i++) {
			if (hide[i]) {
				hide[i].hidden = true;
			}
		}
		if (this.tokenInput) {
			this.tokenInput.value = '';
			this.tokenInput.removeAttribute('name');
		}
		if (this.answerInput) {
			this.answerInput.value = '';
			this.answerInput.removeAttribute('name');
		}

		wrap = document.createElement('div');
		wrap.className = 'adc-shapes__math';

		label = document.createElement('label');
		label.className = 'adc-shapes__math-label';
		label.htmlFor = id;
		label.textContent = fmt(this.i18n.fallbackLabel, data.question || '');

		input = document.createElement('input');
		input.type = 'number';
		input.name = 'adc_math_captcha';
		input.id = id;
		input.className = 'input';
		input.required = true;
		input.autocomplete = 'off';
		input.setAttribute('inputmode', 'numeric');

		hid = document.createElement('input');
		hid.type = 'hidden';
		hid.name = 'adc_math_token';
		hid.value = String(data.token || '');

		wrap.appendChild(label);
		wrap.appendChild(input);
		wrap.appendChild(hid);
		this.el.insertBefore(wrap, this.statusEl);
		this.announce(label.textContent);
		input.focus();
	};

	/* ---------------------------------------------------------------------
	 * Boot
	 * ------------------------------------------------------------------- */

	function boot() {
		var nodes = document.querySelectorAll('[data-adc-shapes]');
		var cfg = window.adcShapesConfig || {};
		var i, el, canvas;

		for (i = 0; i < nodes.length; i++) {
			el = nodes[i];
			if (el.getAttribute('data-adc-shapes-init') === '1') {
				continue;
			}
			canvas = el.querySelector('.adc-shapes__canvas');
			if (!canvas || !canvas.getContext || !canvas.getContext('2d')) {
				continue;
			}
			el.setAttribute('data-adc-shapes-init', '1');
			new Widget(el, cfg); // eslint-disable-line no-new
		}
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', boot);
	} else {
		boot();
	}
})();
