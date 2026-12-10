export namespace config {
	
	export class Config {
	    githubRepo: string;
	    githubToken: string;
	    checkUpdatesOnStartup: boolean;
	    notifications: boolean;
	    dnsIntervalSec: number;
	    pingIntervalMs: number;
	
	    static createFrom(source: any = {}) {
	        return new Config(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.githubRepo = source["githubRepo"];
	        this.githubToken = source["githubToken"];
	        this.checkUpdatesOnStartup = source["checkUpdatesOnStartup"];
	        this.notifications = source["notifications"];
	        this.dnsIntervalSec = source["dnsIntervalSec"];
	        this.pingIntervalMs = source["pingIntervalMs"];
	    }
	}

}

export namespace core {
	
	export class MonitorInfo {
	    id: string;
	    kind: string;
	    label: string;
	    status: string;
	    detail: string;
	    // Go type: time
	    startedAt: any;
	    // Go type: time
	    updatedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new MonitorInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.kind = source["kind"];
	        this.label = source["label"];
	        this.status = source["status"];
	        this.detail = source["detail"];
	        this.startedAt = this.convertValues(source["startedAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace dnsinspect {
	
	export class Record {
	    type: string;
	    name: string;
	    ttl: number;
	    value: string;
	    priority: number;
	
	    static createFrom(source: any = {}) {
	        return new Record(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.name = source["name"];
	        this.ttl = source["ttl"];
	        this.value = source["value"];
	        this.priority = source["priority"];
	    }
	}
	export class TypeResult {
	    type: string;
	    name: string;
	    records: Record[];
	    rttMs: number;
	    error: string;
	    status: string;
	
	    static createFrom(source: any = {}) {
	        return new TypeResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.name = source["name"];
	        this.records = this.convertValues(source["records"], Record);
	        this.rttMs = source["rttMs"];
	        this.error = source["error"];
	        this.status = source["status"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Report {
	    // Go type: time
	    at: any;
	    domain: string;
	    resolverAddr: string;
	    results: TypeResult[];
	    ptr: Record<string, string>;
	    dnssec: boolean;
	    totalMs: number;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.domain = source["domain"];
	        this.resolverAddr = source["resolverAddr"];
	        this.results = this.convertValues(source["results"], TypeResult);
	        this.ptr = source["ptr"];
	        this.dnssec = source["dnssec"];
	        this.totalMs = source["totalMs"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace dnsprop {
	
	export class Resolver {
	    name: string;
	    addr: string;
	    country: string;
	
	    static createFrom(source: any = {}) {
	        return new Resolver(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.addr = source["addr"];
	        this.country = source["country"];
	    }
	}
	export class Result {
	    resolver: Resolver;
	    answers: string[];
	    ttl: number;
	    rttMs: number;
	    error: string;
	    state: string;
	
	    static createFrom(source: any = {}) {
	        return new Result(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.resolver = this.convertValues(source["resolver"], Resolver);
	        this.answers = source["answers"];
	        this.ttl = source["ttl"];
	        this.rttMs = source["rttMs"];
	        this.error = source["error"];
	        this.state = source["state"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Run {
	    // Go type: time
	    at: any;
	    domain: string;
	    type: string;
	    expected: string;
	    results: Result[];
	    upToDate: number;
	    total: number;
	    converged: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Run(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.domain = source["domain"];
	        this.type = source["type"];
	        this.expected = source["expected"];
	        this.results = this.convertValues(source["results"], Result);
	        this.upToDate = source["upToDate"];
	        this.total = source["total"];
	        this.converged = source["converged"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace ping {
	
	export class Stats {
	    target: string;
	    ip: string;
	    proto: string;
	    sent: number;
	    recv: number;
	    lossPct: number;
	    lastMs: number;
	    minMs: number;
	    avgMs: number;
	    maxMs: number;
	    jitterMs: number;
	    consecutiveLost: number;
	
	    static createFrom(source: any = {}) {
	        return new Stats(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.target = source["target"];
	        this.ip = source["ip"];
	        this.proto = source["proto"];
	        this.sent = source["sent"];
	        this.recv = source["recv"];
	        this.lossPct = source["lossPct"];
	        this.lastMs = source["lastMs"];
	        this.minMs = source["minMs"];
	        this.avgMs = source["avgMs"];
	        this.maxMs = source["maxMs"];
	        this.jitterMs = source["jitterMs"];
	        this.consecutiveLost = source["consecutiveLost"];
	    }
	}

}

export namespace tlscert {
	
	export class Cert {
	    subject: string;
	    subjectOrg: string;
	    issuer: string;
	    issuerOrg: string;
	    serial: string;
	    // Go type: time
	    notBefore: any;
	    // Go type: time
	    notAfter: any;
	    daysLeft: number;
	    sans: string[];
	    sigAlg: string;
	    keyAlg: string;
	    keyBits: number;
	    sha256: string;
	    isCA: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Cert(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.subject = source["subject"];
	        this.subjectOrg = source["subjectOrg"];
	        this.issuer = source["issuer"];
	        this.issuerOrg = source["issuerOrg"];
	        this.serial = source["serial"];
	        this.notBefore = this.convertValues(source["notBefore"], null);
	        this.notAfter = this.convertValues(source["notAfter"], null);
	        this.daysLeft = source["daysLeft"];
	        this.sans = source["sans"];
	        this.sigAlg = source["sigAlg"];
	        this.keyAlg = source["keyAlg"];
	        this.keyBits = source["keyBits"];
	        this.sha256 = source["sha256"];
	        this.isCA = source["isCA"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Report {
	    // Go type: time
	    at: any;
	    host: string;
	    port: number;
	    serverName: string;
	    ip: string;
	    protocol: string;
	    cipher: string;
	    alpn: string;
	    ocspStapled: boolean;
	    chain: Cert[];
	    valid: boolean;
	    verifyError: string;
	    hostnameMatch: boolean;
	    selfSigned: boolean;
	    expired: boolean;
	    daysLeft: number;
	    handshakeMs: number;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.host = source["host"];
	        this.port = source["port"];
	        this.serverName = source["serverName"];
	        this.ip = source["ip"];
	        this.protocol = source["protocol"];
	        this.cipher = source["cipher"];
	        this.alpn = source["alpn"];
	        this.ocspStapled = source["ocspStapled"];
	        this.chain = this.convertValues(source["chain"], Cert);
	        this.valid = source["valid"];
	        this.verifyError = source["verifyError"];
	        this.hostnameMatch = source["hostnameMatch"];
	        this.selfSigned = source["selfSigned"];
	        this.expired = source["expired"];
	        this.daysLeft = source["daysLeft"];
	        this.handshakeMs = source["handshakeMs"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace update {
	
	export class Info {
	    current: string;
	    latest: string;
	    available: boolean;
	    url: string;
	    notes: string;
	    error: string;
	    // Go type: time
	    checkedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Info(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.current = source["current"];
	        this.latest = source["latest"];
	        this.available = source["available"];
	        this.url = source["url"];
	        this.notes = source["notes"];
	        this.error = source["error"];
	        this.checkedAt = this.convertValues(source["checkedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace whois {
	
	export class ASN {
	    number: number;
	    name: string;
	    country: string;
	    rir: string;
	    org: string;
	
	    static createFrom(source: any = {}) {
	        return new ASN(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.number = source["number"];
	        this.name = source["name"];
	        this.country = source["country"];
	        this.rir = source["rir"];
	        this.org = source["org"];
	    }
	}
	export class Domain {
	    name: string;
	    handle: string;
	    status: string[];
	    registrar: string;
	    registrarUrl: string;
	    created: string;
	    updated: string;
	    expires: string;
	    nameservers: string[];
	    dnssec: boolean;
	    registrant: string;
	
	    static createFrom(source: any = {}) {
	        return new Domain(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.handle = source["handle"];
	        this.status = source["status"];
	        this.registrar = source["registrar"];
	        this.registrarUrl = source["registrarUrl"];
	        this.created = source["created"];
	        this.updated = source["updated"];
	        this.expires = source["expires"];
	        this.nameservers = source["nameservers"];
	        this.dnssec = source["dnssec"];
	        this.registrant = source["registrant"];
	    }
	}
	export class IP {
	    start: string;
	    end: string;
	    cidr: string;
	    name: string;
	    handle: string;
	    country: string;
	    org: string;
	    rir: string;
	    abuse: string;
	    asn: number;
	    asnName: string;
	
	    static createFrom(source: any = {}) {
	        return new IP(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.start = source["start"];
	        this.end = source["end"];
	        this.cidr = source["cidr"];
	        this.name = source["name"];
	        this.handle = source["handle"];
	        this.country = source["country"];
	        this.org = source["org"];
	        this.rir = source["rir"];
	        this.abuse = source["abuse"];
	        this.asn = source["asn"];
	        this.asnName = source["asnName"];
	    }
	}
	export class Report {
	    // Go type: time
	    at: any;
	    query: string;
	    kind: string;
	    source: string;
	    server: string;
	    domain?: Domain;
	    ip?: IP;
	    asn?: ASN;
	    raw: string;
	    warning: string;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.at = this.convertValues(source["at"], null);
	        this.query = source["query"];
	        this.kind = source["kind"];
	        this.source = source["source"];
	        this.server = source["server"];
	        this.domain = this.convertValues(source["domain"], Domain);
	        this.ip = this.convertValues(source["ip"], IP);
	        this.asn = this.convertValues(source["asn"], ASN);
	        this.raw = source["raw"];
	        this.warning = source["warning"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

