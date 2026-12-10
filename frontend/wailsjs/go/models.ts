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

