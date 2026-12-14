"""Prospective pure action selectors. No environment, rollout or policy loading.

These are preparation artefacts, not evaluated baselines. Their only policy inputs
are an observation array and its admissible-action mask. A harness must provide
one isolated decision RNG seed per predeclared case, separately from env.reset.
"""
from dataclasses import dataclass, field
import hashlib,json
import numpy as np

NODE_ACTIONS=('discover_network','enumerate_host','enumerate_service','enumerate_application',
              'assess_vulnerability','obtain_credential','authenticate','pivot',
              'escalate_privilege','access_asset')
GREEDY_PRIORITY=('access_asset','exploit','obtain_credential','authenticate','pivot',
                 'discover_network','enumerate_host','enumerate_service',
                 'enumerate_application','assess_vulnerability','escalate_privilege')

def decision_seed(replica_seed,topology_seed,evaluation_seed):
    payload=json.dumps(['rlredteam-supplementary-random-v1',int(replica_seed),int(topology_seed),int(evaluation_seed)],separators=(',',':')).encode()
    return int.from_bytes(hashlib.sha256(payload).digest()[:8],'big')

def _valid(observation,action_mask):
    obs=np.asarray(observation)
    mask=np.asarray(action_mask)
    if obs.shape!=(11809,) or mask.shape!=(968,):
        raise ValueError('registered interface mismatch')
    if not np.all((mask==0)|(mask==1)):
        raise ValueError('binary admissibility mask required')
    indices=np.flatnonzero(mask)
    if not len(indices):
        raise ValueError('no admissible action; measurement exception, not objective failure')
    return indices

@dataclass
class UniformAdmissibleRandom:
    seed:int
    rng:object=field(init=False,repr=False)
    def __post_init__(self):self.rng=np.random.default_rng(self.seed)
    def act(self,observation,action_mask):
        return int(self.rng.choice(_valid(observation,action_mask)))

@dataclass(frozen=True)
class MaskPriorityGreedy:
    """Static public action-kind priority; lowest opaque slot breaks ties.

    No future reward, entity identifier, topology object, credential object or
    privileged state is accepted. Established prerequisites are enforced by the
    identical environment-produced mask, never by assumed exploit success.
    """
    def act(self,observation,action_mask):
        valid=_valid(observation,action_mask)
        rank={name:i for i,name in enumerate(GREEDY_PRIORITY)}
        def key(index):
            kind=NODE_ACTIONS[int(index)//96] if index<960 else 'exploit'
            return rank[kind],int(index)
        return int(min(valid,key=key))

def synthetic_self_check():
    obs=np.zeros(11809,dtype=np.float32);mask=np.zeros(968,dtype=bool)
    mask[[0,100,960,967]]=True
    a=UniformAdmissibleRandom(123);b=UniformAdmissibleRandom(123)
    seq=[a.act(obs,mask) for _ in range(200)]
    assert seq==[b.act(obs,mask) for _ in range(200)]
    assert set(seq)<=set(np.flatnonzero(mask))
    assert MaskPriorityGreedy().act(obs,mask)==960
    mask[864]=True
    assert MaskPriorityGreedy().act(obs,mask)==864
    try:MaskPriorityGreedy().act(obs,np.zeros(968,dtype=bool))
    except ValueError:pass
    else:raise AssertionError('empty mask accepted')
    return dict(status='PASS',fixture='fabricated observations/masks only',episodes=0)
