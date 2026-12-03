/**
 * @name Intra-Procedural AST & CFG Corruption (ErrorExpr Black Holes)
 * @description Detects unparseable C/GNU expressions replaced by CodeQL's EDG frontend
 *              with ErrorExpr AST black holes inside function bodies, branch conditions,
 *              and call arguments.
 * @kind table
 * @id cpp/kernel-db-test/ast-corruption
 */

import cpp

/**
 * Holds if `fn` is an autoconf/Kbuild feature-probe dummy function
 * (`conftest_*` in `conftest*.c`) that intentionally tests incompatible kernel
 * API signatures during build configuration.
 */
predicate isConftestFunction(Function fn) {
  fn.getName().matches("conftest_%") or
  fn.getFile().getBaseName().matches("conftest%.c")
}

/**
 * Holds if `e` is an intra-procedural `ErrorExpr` inside a real (non-conftest)
 * kernel function.
 */
predicate isKernelIntraProceduralErrorExpr(ErrorExpr e) {
  exists(Function fn |
    fn = e.getEnclosingFunction() and
    not isConftestFunction(fn)
  )
}

from
  int totalErrorExprs,
  int totalDefinedFunctions,
  int corruptedFunctions,
  int conditionErrorExprs,
  int callArgErrorExprs,
  int returnErrorExprs
where
  totalErrorExprs = count(ErrorExpr e | isKernelIntraProceduralErrorExpr(e)) and
  totalDefinedFunctions = count(Function fn |
    fn.hasDefinition() and exists(fn.getBlock()) and not isConftestFunction(fn)
  ) and
  corruptedFunctions = count(Function fn |
    fn.hasDefinition() and
    not isConftestFunction(fn) and
    exists(ErrorExpr e | e.getEnclosingFunction() = fn)
  ) and
  conditionErrorExprs = count(ErrorExpr e |
    isKernelIntraProceduralErrorExpr(e) and
    (
      exists(IfStmt i | i.getCondition().getAChild*() = e) or
      exists(Loop l | l.getCondition().getAChild*() = e) or
      exists(ConditionalExpr c | c.getCondition().getAChild*() = e)
    )
  ) and
  callArgErrorExprs = count(ErrorExpr e |
    isKernelIntraProceduralErrorExpr(e) and
    exists(Call c | c.getAnArgument().getAChild*() = e or c.getAChild() = e)
  ) and
  returnErrorExprs = count(ErrorExpr e |
    isKernelIntraProceduralErrorExpr(e) and
    exists(ReturnStmt r | r.getExpr().getAChild*() = e)
  )
select
  totalErrorExprs,
  totalDefinedFunctions,
  corruptedFunctions,
  conditionErrorExprs,
  callArgErrorExprs,
  returnErrorExprs
