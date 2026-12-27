use syn::{
    BinOp, Block, Expr,
    visit::{self, Visit},
};

#[derive(Default)]
pub struct Flow {
    pub decisions: usize,
    pub weight: usize,
    pub cognitive: usize,
    pub nesting: usize,
    depth: usize,
}

pub fn measure(block: &Block) -> Flow {
    let mut flow = Flow::default();
    flow.visit_block(block);
    flow.weight += flow.decisions;
    flow
}

fn logical_operator(op: &BinOp) -> Option<&'static str> {
    match op {
        BinOp::And(_) => Some("&&"),
        BinOp::Or(_) => Some("||"),
        _ => None,
    }
}

fn decisions(expr: &Expr) -> usize {
    match expr {
        Expr::If(_) | Expr::While(_) | Expr::ForLoop(_) | Expr::Loop(_) => 1,
        Expr::Binary(binary) => usize::from(matches!(binary.op, BinOp::And(_) | BinOp::Or(_))),
        Expr::Match(branch) => branch.arms.len().saturating_sub(1),
        _ => 0,
    }
}

fn nests(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::If(_) | Expr::While(_) | Expr::ForLoop(_) | Expr::Loop(_) | Expr::Match(_)
    )
}

impl Flow {
    fn enter(&mut self, delta: usize) {
        self.weight += self.depth * delta;
        self.cognitive += (1 + self.depth) * delta;
        self.depth += delta;
        self.nesting = self.nesting.max(self.depth);
    }
}

impl<'ast> Visit<'ast> for Flow {
    // A local item has its own function metrics.
    fn visit_item(&mut self, _: &'ast syn::Item) {}

    fn visit_local_init(&mut self, init: &'ast syn::LocalInit) {
        let delta = usize::from(init.diverge.is_some());
        self.decisions += delta;
        self.enter(delta);
        visit::visit_local_init(self, init);
        self.depth -= delta;
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.decisions += usize::from(arm.guard.is_some());
        visit::visit_arm(self, arm);
    }

    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        self.visit_expr(&branch.cond);
        self.visit_block(&branch.then_branch);
        if let Some((_, other)) = &branch.else_branch {
            let chain = usize::from(matches!(**other, Expr::If(_)));
            self.cognitive += 1 - chain;
            self.depth -= chain;
            self.visit_expr(other);
            self.depth += chain;
        }
    }

    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        // Logical operators are left-associative. A parenthesis starts a new sequence.
        if let Some(op) = logical_operator(&binary.op) {
            let continuation =
                matches!(&*binary.left,Expr::Binary(left) if logical_operator(&left.op)==Some(op));
            self.cognitive += usize::from(!continuation);
        }
        visit::visit_expr_binary(self, binary);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        self.decisions += decisions(expr);
        let delta = usize::from(nests(expr));
        self.enter(delta);
        visit::visit_expr(self, expr);
        self.depth -= delta;
    }
}
