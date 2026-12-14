#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { performance } = require('node:perf_hooks');

const VERSION = '2.2.0';

const FIELDS = Object.freeze({
    rxBytes: 'rx_bytes',
    txBytes: 'tx_bytes',
    rxPackets: 'rx_packets',
    txPackets: 'tx_packets',
    rxErrors: 'rx_errors',
    txErrors: 'tx_errors',
    rxDropped: 'rx_dropped',
    txDropped: 'tx_dropped'
});

const FIELD_NAMES = Object.keys(FIELDS);

function validateInterface(name) {
    if (
        typeof name !== 'string' ||
        Buffer.byteLength(name) < 1 ||
        Buffer.byteLength(name) > 15 ||
        !/^[A-Za-z0-9_.:-]+$/.test(name) ||
        name === '.' ||
        name === '..'
    ) {
        throw new Error(`Invalid network interface: ${name}`);
    }

    return name;
}

function integer(value, name, minimum = 0) {
    const text = String(value);

    if (!/^\d+$/.test(text)) {
        throw new Error(`${name} must be an integer`);
    }

    const result = Number(text);

    if (!Number.isSafeInteger(result) || result < minimum) {
        throw new Error(`${name} must be at least ${minimum}`);
    }

    return result;
}

function decimal(value, name, minimum = 0) {
    const text = String(value);

    if (!/^(?:\d+)(?:\.\d+)?$/.test(text)) {
        throw new Error(`${name} must be a nonnegative number`);
    }

    const result = Number(text);

    if (!Number.isFinite(result) || result < minimum) {
        throw new Error(`${name} must be at least ${minimum}`);
    }

    return result;
}

function zeros() {
    return Object.fromEntries(FIELD_NAMES.map(key => [key, 0n]));
}

function serialize(value) {
    return JSON.stringify(value, (_, item) => {
        return typeof item === 'bigint' ? item.toString() : item;
    });
}

function formatBytes(value) {
    let number = Number(value);

    if (!Number.isFinite(number) || number < 0) {
        return 'N/A';
    }

    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
    let index = 0;

    while (number >= 1024 && index < units.length - 1) {
        number /= 1024;
        index++;
    }

    return `${number.toFixed(index === 0 ? 0 : 2)} ${units[index]}`;
}

function formatRate(value) {
    return `${formatBytes(value)}/s`;
}

function calculateDelta(previous, current) {
    const delta = zeros();
    const resets = [];

    for (const key of FIELD_NAMES) {
        if (current[key] < previous[key]) {
            resets.push(key);
        } else {
            delta[key] = current[key] - previous[key];
        }
    }

    return { delta, resets };
}

function mean(values) {
    if (!values.length) {
        return 0;
    }

    return values.reduce((total, value) => total + value, 0) / values.length;
}

function finiteNumber(value) {
    return Number.isFinite(value) ? value : null;
}

class InterfaceMonitor {
    constructor(name, options) {
        this.name = validateInterface(name);
        this.options = options;
        this.base = path.join('/sys/class/net', this.name);
        this.previous = null;
        this.previousTime = null;
        this.lastCounters = null;
        this.totals = zeros();
        this.sampleCount = 0;
        this.resetCount = 0;
        this.errorCount = 0;
        this.consecutiveFailures = 0;
        this.history = [];
        this.lastRates = null;
        this.peaks = {
            rxBytesPerSecond: 0,
            txBytesPerSecond: 0,
            rxPacketsPerSecond: 0,
            txPacketsPerSecond: 0
        };
        this.measuredSeconds = 0;
        this.lastAlertTime = new Map();
        this.identity = null;
        this.metadata = null;
        this.alertCount = 0;
    }

    async exists() {
        try {
            const result = await fs.stat(this.base);
            return result.isDirectory();
        } catch {
            return false;
        }
    }

    async readCounters() {
        const values = await Promise.all(
            FIELD_NAMES.map(async key => {
                const filename = path.join(
                    this.base,
                    'statistics',
                    FIELDS[key]
                );

                const content = (
                    await fs.readFile(filename, 'utf8')
                ).trim();

                if (!/^\d+$/.test(content)) {
                    throw new Error(
                        `Invalid ${FIELDS[key]} counter on ${this.name}`
                    );
                }

                return BigInt(content);
            })
        );

        const result = {};

        FIELD_NAMES.forEach((key, index) => {
            result[key] = values[index];
        });

        return result;
    }

    async readMetadata() {
        const result = { interface: this.name };

        for (const field of ['operstate', 'mtu', 'speed', 'address', 'ifindex', 'iflink', 'carrier', 'duplex', 'carrier_changes']) {
            try {
                result[field] = (
                    await fs.readFile(path.join(this.base, field), 'utf8')
                ).trim();
            } catch {
                result[field] = null;
            }
        }

        return result;
    }

    async establishBaseline() {
        const counters = await this.readCounters();
        this.metadata = await this.readMetadata();
        this.identity = this.metadata.ifindex;

        this.previous = counters;
        this.previousTime = performance.now();
        this.lastCounters = counters;
        this.consecutiveFailures = 0;
    }

    rollingRates() {
        const keys = Object.keys(this.peaks);
        const result = {};

        for (const key of keys) {
            const seconds = this.history.reduce((sum, item) => sum + item.elapsed, 0);
            result[key] = seconds ? this.history.reduce((sum, item) => sum + item[key] * item.elapsed, 0) / seconds : 0;
        }

        return result;
    }

    createAlert(type, value, threshold) {
        const now = performance.now();
        const last = this.lastAlertTime.get(type) ?? -Infinity;

        if (now - last < this.options.cooldown) {
            return null;
        }

        this.lastAlertTime.set(type, now);
        this.alertCount++;

        return {
            timestamp: new Date().toISOString(),
            interface: this.name,
            type,
            value: typeof value === 'bigint' ? value.toString() : value,
            threshold: typeof threshold === 'bigint'
                ? threshold.toString()
                : threshold
        };
    }

    checkAlerts(rates, delta, elapsed) {
        const alerts = [];

        const checks = [
            [
                'HIGH_RX_TRAFFIC',
                rates.rxBytesPerSecond,
                this.options.thresholdBytes
            ],
            [
                'HIGH_TX_TRAFFIC',
                rates.txBytesPerSecond,
                this.options.thresholdBytes
            ],
            [
                'HIGH_RX_ERRORS',
                Number(delta.rxErrors) / elapsed,
                this.options.errorThreshold
            ],
            [
                'HIGH_TX_ERRORS',
                Number(delta.txErrors) / elapsed,
                this.options.errorThreshold
            ],
            [
                'HIGH_RX_DROPPED',
                Number(delta.rxDropped) / elapsed,
                this.options.dropThreshold
            ],
            [
                'HIGH_TX_DROPPED',
                Number(delta.txDropped) / elapsed,
                this.options.dropThreshold
            ]
        ];

        for (const [type, value, threshold] of checks) {
            if (value > threshold) {
                const alert = this.createAlert(type, value, threshold);

                if (alert) {
                    alerts.push(alert);
                }
            }
        }

        return alerts;
    }

    async sample() {
        const counters = await this.readCounters();
        const now = performance.now();
        this.metadata = await this.readMetadata();
        const identity = this.metadata.ifindex;
        if (this.identity !== null && identity !== this.identity) {
            this.previous = null;
            this.history = [];
            this.lastRates = null;
            this.resetCount++;
        }
        this.identity = identity;

        if (!this.previous || this.previousTime === null) {
            this.previous = counters;
            this.previousTime = now;
            this.lastCounters = counters;
            this.consecutiveFailures = 0;
            return null;
        }

        const elapsed = (now - this.previousTime) / 1000;
        const result = calculateDelta(this.previous, counters);

        this.previous = counters;
        this.previousTime = now;
        this.lastCounters = counters;
        this.consecutiveFailures = 0;

        if (result.resets.length > 0) {
            this.resetCount++;
            this.history = [];
            this.lastRates = null;

            return {
                type: 'reset',
                timestamp: new Date().toISOString(),
                interface: this.name,
                counters: result.resets
            };
        }

        if (elapsed <= 0) {
            return null;
        }

        for (const key of FIELD_NAMES) {
            this.totals[key] += result.delta[key];
        }

        this.measuredSeconds += elapsed;
        this.sampleCount++;

        const rates = {
            rxBytesPerSecond: Number(result.delta.rxBytes) / elapsed,
            txBytesPerSecond: Number(result.delta.txBytes) / elapsed,
            rxPacketsPerSecond: Number(result.delta.rxPackets) / elapsed,
            txPacketsPerSecond: Number(result.delta.txPackets) / elapsed
        };

        for (const key of Object.keys(this.peaks)) {
            this.peaks[key] = Math.max(this.peaks[key], rates[key]);
        }

        this.lastRates = rates;
        this.history.push({ ...rates, elapsed });

        if (this.history.length > this.options.historySize) {
            this.history.shift();
        }

        return {
            type: 'sample',
            timestamp: new Date().toISOString(),
            interface: this.name,
            elapsedSeconds: elapsed,
            delta: result.delta,
            rates,
            rollingRates: this.rollingRates(),
            metadata: this.metadata,
            utilization: utilization(rates, this.metadata),
            alerts: this.checkAlerts(rates, result.delta, elapsed)
        };
    }

    summary() {
        const totals = this.totals;
        const totalBytes = totals.rxBytes + totals.txBytes;
        const totalPackets = totals.rxPackets + totals.txPackets;
        const totalErrors = totals.rxErrors + totals.txErrors;

        return {
            interface: this.name,
            samples: this.sampleCount,
            resets: this.resetCount,
            errors: this.errorCount,
            alerts: this.alertCount,
            measuredSeconds: this.measuredSeconds,
            totals,
            lastCounters: this.lastCounters,
            metadata: this.metadata,
            averageRates: {
                rxBytesPerSecond: this.measuredSeconds > 0
                    ? finiteNumber(Number(totals.rxBytes) / this.measuredSeconds)
                    : 0,
                txBytesPerSecond: this.measuredSeconds > 0
                    ? finiteNumber(Number(totals.txBytes) / this.measuredSeconds)
                    : 0
            },
            lastRates: this.lastRates,
            rollingRates: this.rollingRates(),
            peakRates: this.peaks,
            averagePacketSize: totalPackets > 0n
                ? finiteNumber(Number(totalBytes) / Number(totalPackets))
                : null,
            errorRatePercent: totalPackets > 0n
                ? finiteNumber(Number(totalErrors) / Number(totalPackets) * 100)
                : null
        };
    }
}

class NetworkMonitor extends EventEmitter {
    constructor(interfaceNames, options = {}) {
        super();

        this.options = {
            duration: options.duration ?? 0,
            interval: options.interval ?? 1000,
            thresholdBytes: options.thresholdBytes ?? 50 * 1024 * 1024,
            errorThreshold: options.errorThreshold ?? 1000,
            dropThreshold: options.dropThreshold ?? 100,
            cooldown: options.cooldown ?? 5000,
            historySize: options.historySize ?? 60,
            maxFailures: options.maxFailures ?? 5
        };

        if (!Array.isArray(interfaceNames) || !interfaceNames.length) {
            throw new Error('At least one interface is required');
        }

        this.interfaces = [...new Set(interfaceNames)].map(
            name => new InterfaceMonitor(name, this.options)
        );

        this.state = 'stopped';
        this.startedAt = null;
        this.stoppedAt = null;
        this.activeSince = null;
        this.activeMilliseconds = 0;
        this.timer = null;
        this.durationTimer = null;
        this.pending = null;
        this.stopPromise = null;
        this.alertCount = 0;
        this.errorCount = 0;
    }

    async start() {
        if (this.state !== 'stopped' || this.startedAt !== null) {
            throw new Error('Monitor has already been started');
        }

        for (const iface of this.interfaces) {
            if (!await iface.exists()) {
                throw new Error(`Interface does not exist: ${iface.name}`);
            }

            await iface.establishBaseline();
        }

        this.startedAt = new Date().toISOString();
        this.activeSince = performance.now();
        this.state = 'running';

        this.emit('started', {
            interfaces: this.interfaces.map(item => item.name),
            options: this.options
        });

        this.deadline = performance.now() + this.options.interval;
        this.schedule();

        if (this.options.duration > 0) {
            this.durationTimer = setTimeout(() => {
                this.stop().catch(error => this.emit('monitorError', error));
            }, this.options.duration * 1000);
        }
    }

    schedule() {
        if (this.state !== 'running') {
            return;
        }

        this.timer = setTimeout(() => {
            this.timer = null;

            if (this.state !== 'running') {
                return;
            }

            const pending = this.sampleAll();
            this.pending = pending;

            pending
                .catch(error => this.emit('monitorError', error))
                .finally(() => {
                    if (this.pending === pending) {
                        this.pending = null;
                    }

                    if (this.state === 'running') {
                        this.deadline += this.options.interval;
                        if (this.deadline <= performance.now()) this.deadline = performance.now() + this.options.interval;
                        this.schedule();
                    }
                });
        }, Math.max(0, this.deadline - performance.now()));
    }

    async sampleAll() {
        const results = await Promise.allSettled(
            this.interfaces.map(iface => iface.sample())
        );

        for (let i = 0; i < results.length; i++) {
            const iface = this.interfaces[i];
            const result = results[i];

            if (result.status === 'rejected') {
                iface.errorCount++;
                iface.consecutiveFailures++;
                this.errorCount++;

                this.emit('monitorError', {
                    interface: iface.name,
                    message: result.reason?.message ?? String(result.reason),
                    failures: iface.consecutiveFailures
                });

                // Rebaseline independently after a failed read; other links keep running.
                iface.previous = null;
                iface.previousTime = null;
                iface.history = [];
                iface.lastRates = null;
                if (iface.consecutiveFailures === this.options.maxFailures) {
                    this.emit('monitorError', { interface: iface.name,
                        message: 'Failure threshold reached; continuing recovery attempts' });
                }

                continue;
            }

            const data = result.value;

            if (!data) {
                continue;
            }

            if (data.type === 'reset') {
                this.emit('reset', data);
                continue;
            }

            this.emit('sample', data);

            for (const alert of data.alerts) {
                this.alertCount++;
                this.emit('alert', alert);
            }
        }
    }

    pause() {
        if (this.state !== 'running') {
            return;
        }

        this.activeMilliseconds += performance.now() - this.activeSince;
        this.activeSince = null;
        this.state = 'paused';

        if (this.timer !== null) {
            clearTimeout(this.timer);
            this.timer = null;
        }

        this.emit('paused');
    }

    async resume() {
        if (this.state !== 'paused') {
            return;
        }

        if (this.pending) {
            await this.pending;
        }

        for (const iface of this.interfaces) {
            await iface.establishBaseline();
        }

        if (this.state !== 'paused') return;
        this.activeSince = performance.now();
        this.deadline = performance.now() + this.options.interval;
        this.state = 'running';
        this.emit('resumed');
        this.schedule();
    }

    elapsedSeconds() {
        let milliseconds = this.activeMilliseconds;

        if (this.activeSince !== null) {
            milliseconds += performance.now() - this.activeSince;
        }

        return milliseconds / 1000;
    }

    async stop() {
        if (this.stopPromise) {
            return this.stopPromise;
        }

        if (this.state === 'stopped') {
            return this.summary();
        }

        this.stopPromise = this.finishStop();
        return this.stopPromise;
    }

    async finishStop() {
        if (this.activeSince !== null) {
            this.activeMilliseconds += performance.now() - this.activeSince;
            this.activeSince = null;
        }

        this.state = 'stopped';

        if (this.timer !== null) {
            clearTimeout(this.timer);
            this.timer = null;
        }

        if (this.durationTimer !== null) {
            clearTimeout(this.durationTimer);
            this.durationTimer = null;
        }

        if (this.pending) {
            await this.pending;
        }

        this.stoppedAt = new Date().toISOString();

        const result = this.summary();
        this.emit('stopped', result);

        return result;
    }

    summary() {
        return {
            version: VERSION,
            state: this.state,
            startedAt: this.startedAt,
            stoppedAt: this.stoppedAt,
            activeSeconds: this.elapsedSeconds(),
            alerts: this.alertCount,
            errors: this.errorCount,
            interfaces: this.interfaces.map(iface => iface.summary())
        };
    }
}

class ConsoleRenderer {
    started(data) {
        console.log(`RXTX Monitor v${VERSION}`);
        console.log(`Interfaces: ${data.interfaces.join(', ')}`);
        console.log(`Sampling interval: ${data.options.interval} ms`);
        console.log(
            `Traffic threshold: ${formatRate(data.options.thresholdBytes)}`
        );
        console.log('Press Ctrl+C to stop');
        console.log('');
    }

    sample(data) {
        const time = data.timestamp.replace('T', ' ').slice(0, 19);

        console.log(`[${time}] ${data.interface}`);
        console.log(
            `  RX  ${formatRate(data.rates.rxBytesPerSecond).padStart(15)}  ` +
            `${data.rates.rxPacketsPerSecond.toFixed(1)} packets/s`
        );
        console.log(
            `  TX  ${formatRate(data.rates.txBytesPerSecond).padStart(15)}  ` +
            `${data.rates.txPacketsPerSecond.toFixed(1)} packets/s`
        );
        console.log(
            `  Rolling RX: ${formatRate(data.rollingRates.rxBytesPerSecond)}`
        );
        console.log(
            `  Rolling TX: ${formatRate(data.rollingRates.txBytesPerSecond)}`
        );

        if (data.delta.rxErrors > 0n || data.delta.txErrors > 0n) {
            console.log(
                `  Errors: RX=${data.delta.rxErrors} TX=${data.delta.txErrors}`
            );
        }

        if (data.delta.rxDropped > 0n || data.delta.txDropped > 0n) {
            console.log(
                `  Dropped: RX=${data.delta.rxDropped} TX=${data.delta.txDropped}`
            );
        }

        console.log('');
    }

    alert(data) {
        console.log(
            `ALERT ${data.interface}: ${data.type} ` +
            `value=${data.value} threshold=${data.threshold}`
        );
    }

    reset(data) {
        console.log(
            `Counter reset on ${data.interface}: ${data.counters.join(', ')}`
        );
    }

    error(data) {
        console.error(
            `Monitor error: ${data.interface ?? 'general'}: ` +
            `${data.message ?? String(data)}`
        );
    }

    summary(data) {
        console.log('');
        console.log('='.repeat(64));
        console.log('RXTX MONITOR SUMMARY');
        console.log('='.repeat(64));
        console.log(`Active duration: ${data.activeSeconds.toFixed(2)} seconds`);
        console.log(`Alerts: ${data.alerts}`);
        console.log(`Errors: ${data.errors}`);

        for (const iface of data.interfaces) {
            console.log('');
            console.log(`Interface: ${iface.interface}`);
            console.log(`Samples: ${iface.samples}`);
            console.log(`Counter resets: ${iface.resets}`);
            console.log(`RX total: ${formatBytes(iface.totals.rxBytes)}`);
            console.log(`TX total: ${formatBytes(iface.totals.txBytes)}`);
            console.log(
                `RX average: ${formatRate(iface.averageRates.rxBytesPerSecond)}`
            );
            console.log(
                `TX average: ${formatRate(iface.averageRates.txBytesPerSecond)}`
            );
            console.log(
                `RX peak: ${formatRate(iface.peakRates.rxBytesPerSecond)}`
            );
            console.log(
                `TX peak: ${formatRate(iface.peakRates.txBytesPerSecond)}`
            );
            console.log(`RX packets: ${iface.totals.rxPackets}`);
            console.log(`TX packets: ${iface.totals.txPackets}`);
            console.log(
                `Errors: RX=${iface.totals.rxErrors} TX=${iface.totals.txErrors}`
            );
            console.log(
                `Dropped: RX=${iface.totals.rxDropped} TX=${iface.totals.txDropped}`
            );

            if (iface.averagePacketSize !== null) {
                console.log(
                    `Average packet size: ${iface.averagePacketSize.toFixed(1)} B`
                );
            }
        }

        console.log('='.repeat(64));
    }
}

async function listInterfaces() {
    const names = await fs.readdir('/sys/class/net');
    const results = [];

    for (const name of names.sort()) {
        const iface = new InterfaceMonitor(name, {});
        results.push(await iface.readMetadata());
    }

    return results;
}

function parseArgs(argv) {
    const options = {
        interfaces: [],
        duration: 0,
        interval: 1000,
        thresholdBytes: 50 * 1024 * 1024,
        errorThreshold: 1000,
        dropThreshold: 100,
        cooldown: 5000,
        historySize: 60,
        maxFailures: 5,
        json: false,
        ndjson: false,
        list: false,
        all: false,
        dashboard: false,
        extended: false,
        csv: false,
        selfTest: false,
        snapshot: null,
        diff: null,
        help: false,
        version: false
    };

    const numericOptions = {
        '--interval': ['interval', 100],
        '--errors': ['errorThreshold', 0],
        '--drops': ['dropThreshold', 0],
        '--cooldown': ['cooldown', 0],
        '--history': ['historySize', 1],
        '--max-failures': ['maxFailures', 1]
    };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];

        if (arg === '--help' || arg === '-h') {
            options.help = true;
        } else if (arg === '--version') {
            options.version = true;
        } else if (arg === '--list' || arg === '-l') {
            options.list = true;
        } else if (['--all', '--dashboard', '--extended', '--csv'].includes(arg)) {
            options[arg.slice(2)] = true;
        } else if (arg === '--self-test') {
            options.selfTest = true;
        } else if (arg === '--snapshot' || arg === '--diff') {
            if (++i >= argv.length) throw new Error('Missing file path');
            options[arg === '--snapshot' ? 'snapshot' : 'diff'] = argv[i];
        } else if (arg === '--json') {
            options.json = true;
        } else if (arg === '--ndjson') {
            options.ndjson = true;
        } else if (arg === '--threshold') {
            if (++i >= argv.length) {
                throw new Error('Missing threshold value');
            }

            options.thresholdBytes = decimal(
                argv[i],
                'Traffic threshold'
            ) * 1024 * 1024;
        } else if (Object.hasOwn(numericOptions, arg)) {
            if (++i >= argv.length) {
                throw new Error(`Missing value for ${arg}`);
            }

            const [key, minimum] = numericOptions[arg];
            options[key] = integer(argv[i], arg, minimum);
        } else if (arg.startsWith('-')) {
            throw new Error(`Unknown option: ${arg}`);
        } else if (options.interfaces.length === 0) {
            options.interfaces = arg.split(',').map(validateInterface);
        } else if (/^\d+$/.test(arg) && options.duration === 0) {
            options.duration = integer(arg, 'Duration');
        } else {
            throw new Error(`Unexpected argument: ${arg}`);
        }
    }

    if ([options.json, options.ndjson, options.csv, options.dashboard].filter(Boolean).length > 1) {
        throw new Error('Choose either --json or --ndjson');
    }

    if (
        !options.help &&
        !options.version &&
        !options.list && !options.all && !options.dashboard && !options.selfTest &&
        options.interfaces.length === 0
    ) {
        throw new Error('No network interfaces specified');
    }

    for (const key of ['interval', 'cooldown']) {
        if (options[key] > 2147483647) throw new Error(`${key} exceeds timer limit`);
    }
    if (options.duration > 2147483 || options.historySize > 10000 || !Number.isFinite(options.thresholdBytes)) throw new Error('Option exceeds supported limit');
    if (options.snapshot && options.diff) throw new Error('Choose snapshot or diff');
    options.interfaces = [...new Set(options.interfaces)];

    return options;
}

function printHelp() {
    console.log(`RXTX Monitor v${VERSION}`);
    console.log('');
    console.log('Usage: node main.js <interface[,interface...]> [seconds] [options]');
    console.log('');
    console.log('Options:');
    console.log('  --all                Monitor all visible interfaces');
    console.log('  --dashboard          Live terminal view (TTY)');
    console.log('  --extended           Show link metadata and utilization');
    console.log('  --csv                Stream sample rows');
    console.log('  --snapshot FILE      Save current counters and identity');
    console.log('  --diff FILE          Compare current counters with baseline');
    console.log('  --self-test          Run built-in checks');
    console.log('  --list               List network interfaces');
    console.log('  --interval N         Sampling interval in milliseconds');
    console.log('  --threshold N        Traffic threshold in MiB/s');
    console.log('  --errors N           Error threshold per second');
    console.log('  --drops N            Drop threshold per second');
    console.log('  --cooldown N         Alert cooldown in milliseconds');
    console.log('  --history N          Rolling average sample count');
    console.log('  --max-failures N     Maximum consecutive read failures');
    console.log('  --json               Final JSON summary');
    console.log('  --ndjson             Streaming NDJSON events');
    console.log('  --version            Show version');
    console.log('  --help               Show help');
    console.log('');
    console.log('Examples:');
    console.log('  node main.js --list');
    console.log('  node main.js lo 10');
    console.log('  node main.js eth0 60 --interval 500');
    console.log('  node main.js eth0,lo 30 --threshold 10');
    console.log('  node main.js lo 10 --json');
}

function utilization(rates, metadata) {
    const speed = Number(metadata?.speed);
    if (!(speed > 0) || metadata?.interface === 'lo') return null;
    return { rxPercent: rates.rxBytesPerSecond * 800 / (speed * 1e6),
        txPercent: rates.txBytesPerSecond * 800 / (speed * 1e6) };
}

function renderDashboard(latest) {
    const lines = ['\x1b[2J\x1b[H\x1b[36mRXTX // MONITOR  v' + VERSION + '\x1b[0m',
        'LINUX INTERFACE TELEMETRY   |   Ctrl+C to exit', '─'.repeat(60)];
    for (const [name, data] of latest) {
        lines.push(name + '  ' + (data.metadata?.operstate ?? data.type));
        if (!data.rates) { lines.push('  ' + (data.message ?? 'Counter discontinuity')); continue; }
        for (const direction of ['rx', 'tx']) {
            const rate = data.rates[direction + 'BytesPerSecond'];
            const percent = data.utilization?.[direction + 'Percent'];
            const bar = percent == null ? '' : '  ' + '█'.repeat(Math.min(20, Math.round(percent / 5))) + '░'.repeat(20 - Math.min(20, Math.round(percent / 5))) + ' ' + percent.toFixed(1) + '%';
            lines.push('  ' + direction.toUpperCase() + '  ' + formatRate(rate).padStart(16) + bar);
        }
        lines.push('  Errors RX/TX: ' + data.delta.rxErrors + '/' + data.delta.txErrors + '  Drops: ' + data.delta.rxDropped + '/' + data.delta.txDropped);
    }
    process.stdout.write(lines.join('\n') + '\n');
}

async function snapshotAction(options) {
    const bootId = (await fs.readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
    const namespace = await fs.readlink('/proc/self/ns/net');
    const interfaces = [];
    for (const name of options.interfaces) {
        const iface = new InterfaceMonitor(name, options);
        await iface.establishBaseline();
        interfaces.push({ name, metadata: iface.metadata, counters: iface.lastCounters });
    }
    const current = { schema: 1, bootId, namespace, timestamp: new Date().toISOString(), interfaces };
    if (options.snapshot) {
        await fs.writeFile(options.snapshot, serialize(current) + '\n', { flag: 'wx', mode: 0o600 });
        console.log('Snapshot saved: ' + options.snapshot);
        return;
    }
    const old = JSON.parse(await fs.readFile(options.diff, 'utf8'));
    if (old.schema !== 1 || old.bootId !== bootId || old.namespace !== namespace || !Array.isArray(old.interfaces)) throw new Error('Incompatible snapshot identity or schema');
    const changes = interfaces.map(item => {
        const before = old.interfaces.find(entry => entry.name === item.name);
        if (!before || !item.metadata.ifindex || before.metadata?.ifindex !== item.metadata.ifindex) return { name: item.name, status: 'identity mismatch' };
        const counters = Object.fromEntries(FIELD_NAMES.map(key => {
            const value = before.counters?.[key];
            if (typeof value !== 'string' || !/^\d+$/.test(value)) throw new Error('Invalid snapshot counter');
            return [key, BigInt(value)];
        }));
        return { name: item.name, ...calculateDelta(counters, item.counters) };
    });
    console.log(serialize({ baseline: old.timestamp, current: current.timestamp, changes }));
}

function selfTest() {
    const assert = require('node:assert/strict');
    const before = zeros();
    const after = { ...before, rxBytes: 9007199254740993n };
    assert.equal(calculateDelta(before, after).delta.rxBytes, after.rxBytes);
    assert.deepEqual(calculateDelta(after, before).resets, ['rxBytes']);
    assert.equal(utilization({rxBytesPerSecond: 125000000, txBytesPerSecond: 0}, {speed: '1000'}).rxPercent, 100);
    assert.equal(utilization({}, {speed: '-1'}), null);
    assert.throws(() => parseArgs(['lo', '--interval', '2147483648']));
    assert.throws(() => validateInterface('../bad'));
    assert.equal(parseArgs(['lo', '--csv']).csv, true);
    console.log('7 self-tests passed');
}

async function main() {
    const options = parseArgs(process.argv.slice(2));

    if (options.selfTest) { selfTest(); return; }
    if (options.help) {
        printHelp();
        return;
    }

    if (options.version) {
        console.log(VERSION);
        return;
    }

    if (options.list) {
        const interfaces = await listInterfaces();

        if (options.json || options.ndjson) { console.log(serialize(interfaces)); return; }
        for (const iface of interfaces) {
            console.log(
                `${iface.interface.padEnd(16)} ` +
                `state=${iface.operstate ?? 'unknown'} ` +
                `mtu=${iface.mtu ?? 'unknown'} ` +
                `speed=${iface.speed ?? 'unknown'}`
            );
        }

        return;
    }

    if (options.all || (options.dashboard && !options.interfaces.length)) {
        options.interfaces = (await listInterfaces()).map(item => item.interface);
    }
    if (options.snapshot || options.diff) { await snapshotAction(options); return; }
    if (options.dashboard && !process.stdout.isTTY) throw new Error('Dashboard requires a terminal');
    const monitor = new NetworkMonitor(options.interfaces, options);
    const renderer = new ConsoleRenderer();

    const latest = new Map();
    if (options.csv) console.log('timestamp,interface,elapsed_seconds,rx_bytes_per_second,tx_bytes_per_second,rx_packets_per_second,tx_packets_per_second,rx_errors,tx_errors,rx_dropped,tx_dropped');
    function output(type, data) {
        if (options.csv) {
            if (type === 'sample') console.log([data.timestamp, data.interface, data.elapsedSeconds, ...Object.values(data.rates), data.delta.rxErrors, data.delta.txErrors, data.delta.rxDropped, data.delta.txDropped].join(','));
            if (type === 'error') renderer.error(data);
            return;
        }
        if (options.dashboard) {
            if (type === 'sample' || type === 'reset' || type === 'error') {
                latest.set(data.interface, { ...data, type });
                renderDashboard(latest);
            } else if (type === 'stopped') renderer.summary(data);
            return;
        }
        if (options.ndjson) {
            process.stdout.write(serialize({ type, data }) + '\n');
            return;
        }

        if (options.json) {
            return;
        }

        if (type === 'started') {
            renderer.started(data);
        } else if (type === 'sample') {
            renderer.sample(data);
            if (options.extended) console.log(serialize({metadata: data.metadata, utilization: data.utilization}));
        } else if (type === 'alert') {
            renderer.alert(data);
        } else if (type === 'reset') {
            renderer.reset(data);
        } else if (type === 'error') {
            renderer.error(data);
        } else if (type === 'stopped') {
            renderer.summary(data);
        }
    }

    monitor.on('started', data => output('started', data));
    monitor.on('sample', data => output('sample', data));
    monitor.on('alert', data => output('alert', data));
    monitor.on('reset', data => output('reset', data));
    monitor.on('monitorError', data => output('error', data));

    monitor.on('stopped', data => {
        if (options.json) {
            console.log(serialize(data));
        } else {
            output('stopped', data);
        }
    });

    let shuttingDown = false;

    async function shutdown() {
        if (shuttingDown) {
            return;
        }

        shuttingDown = true;

        try {
            await monitor.stop();
        } catch (error) {
            console.error(error.message);
            process.exitCode = 1;
        }
    }

    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);

    await monitor.start();
    if (shuttingDown) await monitor.stop();
}

if (require.main === module) {
    main().catch(error => {
        console.error(`Error: ${error.message}`);
        process.exitCode = 1;
    });
}

module.exports = {
    InterfaceMonitor,
    NetworkMonitor,
    ConsoleRenderer,
    parseArgs,
    calculateDelta,
    formatBytes
};